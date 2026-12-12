package policy

import (
	"fmt"
	"slices"
	"strings"
)

// Selector decides whether a set of labels matches.
type Selector func(labels map[string]string) bool

// ParseSelector parses Calico's selector language:
//
//	all()  global()  has(k)  k == 'v'  k != 'v'  k in {'a','b'}
//	k not in {'a'}  k contains 'v'  k starts with 'v'  k ends with 'v'
//	!x  x && y  x || y  (x)
//
// An empty selector matches everything, as all() does.
func ParseSelector(s string) (Selector, error) {
	toks, err := tokenize(s)
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return func(map[string]string) bool { return true }, nil
	}
	p := &parser{toks: toks}
	sel, err := p.or()
	if err == nil && p.pos < len(p.toks) {
		err = fmt.Errorf("unexpected %q", p.toks[p.pos].text)
	}
	if err != nil {
		return nil, fmt.Errorf("selector %q: %w", s, err)
	}
	return sel, nil
}

type token struct {
	text   string
	quoted bool
}

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_./-", c) >= 0
}

func tokenize(s string) ([]token, error) {
	var out []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '\'' || c == '"':
			end := strings.IndexByte(s[i+1:], c)
			if end < 0 {
				return nil, fmt.Errorf("selector %q: unterminated string", s)
			}
			out = append(out, token{s[i+1 : i+1+end], true})
			i += end + 2
		case isWord(c):
			j := i
			for j < len(s) && isWord(s[j]) {
				j++
			}
			out = append(out, token{s[i:j], false})
			i = j
		default:
			n := 1
			if i+1 < len(s) {
				switch s[i : i+2] {
				case "==", "!=", "&&", "||":
					n = 2
				}
			}
			out = append(out, token{s[i : i+n], false})
			i += n
		}
	}
	return out, nil
}

type parser struct {
	toks []token
	pos  int
}

func (p *parser) accept(text string) bool {
	if p.pos < len(p.toks) && !p.toks[p.pos].quoted && p.toks[p.pos].text == text {
		p.pos++
		return true
	}
	return false
}

func (p *parser) expect(text string) error {
	if !p.accept(text) {
		return fmt.Errorf("expected %q", text)
	}
	return nil
}

func (p *parser) value() (string, error) {
	if p.pos < len(p.toks) && p.toks[p.pos].quoted {
		p.pos++
		return p.toks[p.pos-1].text, nil
	}
	return "", fmt.Errorf("expected a quoted value")
}

func (p *parser) or() (Selector, error) {
	a, err := p.and()
	for err == nil && p.accept("||") {
		var b Selector
		left := a
		if b, err = p.and(); err == nil {
			a = func(l map[string]string) bool { return left(l) || b(l) }
		}
	}
	return a, err
}

func (p *parser) and() (Selector, error) {
	a, err := p.unary()
	for err == nil && p.accept("&&") {
		var b Selector
		left := a
		if b, err = p.unary(); err == nil {
			a = func(l map[string]string) bool { return left(l) && b(l) }
		}
	}
	return a, err
}

func (p *parser) unary() (Selector, error) {
	if p.accept("!") {
		s, err := p.unary()
		if err != nil {
			return nil, err
		}
		return func(l map[string]string) bool { return !s(l) }, nil
	}
	if p.accept("(") {
		s, err := p.or()
		if err != nil {
			return nil, err
		}
		return s, p.expect(")")
	}
	if p.pos >= len(p.toks) {
		return nil, fmt.Errorf("unexpected end")
	}
	t := p.toks[p.pos]
	if t.quoted || !isWord(t.text[0]) {
		return nil, fmt.Errorf("unexpected %q", t.text)
	}
	p.pos++
	if p.accept("(") {
		switch t.text {
		case "all":
			return func(map[string]string) bool { return true }, p.expect(")")
		case "global":
			// Only endpoints without a namespace. Labels of pods always have one.
			return func(l map[string]string) bool { _, ok := l[labelNamespace]; return !ok }, p.expect(")")
		case "has":
			if p.pos >= len(p.toks) {
				return nil, fmt.Errorf("unexpected end")
			}
			k := p.toks[p.pos].text
			p.pos++
			return func(l map[string]string) bool { _, ok := l[k]; return ok }, p.expect(")")
		}
		return nil, fmt.Errorf("unknown function %q", t.text)
	}
	return p.comparison(t.text)
}

func (p *parser) comparison(k string) (Selector, error) {
	one := func(match func(v string, ok bool, want string) bool) (Selector, error) {
		want, err := p.value()
		return func(l map[string]string) bool { v, ok := l[k]; return match(v, ok, want) }, err
	}
	switch {
	case p.accept("=="):
		return one(func(v string, ok bool, w string) bool { return ok && v == w })
	case p.accept("!="):
		return one(func(v string, ok bool, w string) bool { return !ok || v != w })
	case p.accept("contains"):
		return one(func(v string, ok bool, w string) bool { return ok && strings.Contains(v, w) })
	case p.accept("starts"):
		if err := p.expect("with"); err != nil {
			return nil, err
		}
		return one(func(v string, ok bool, w string) bool { return ok && strings.HasPrefix(v, w) })
	case p.accept("ends"):
		if err := p.expect("with"); err != nil {
			return nil, err
		}
		return one(func(v string, ok bool, w string) bool { return ok && strings.HasSuffix(v, w) })
	case p.accept("in"):
		set, err := p.set()
		return func(l map[string]string) bool { v, ok := l[k]; return ok && slices.Contains(set, v) }, err
	case p.accept("not"):
		if err := p.expect("in"); err != nil {
			return nil, err
		}
		set, err := p.set()
		return func(l map[string]string) bool { v, ok := l[k]; return !ok || !slices.Contains(set, v) }, err
	}
	return nil, fmt.Errorf("expected an operator after %q", k)
}

func (p *parser) set() ([]string, error) {
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	var out []string
	for !p.accept("}") {
		if len(out) > 0 {
			if err := p.expect(","); err != nil {
				return nil, err
			}
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// LabelSelector is Kubernetes' metav1.LabelSelector.
type LabelSelector struct {
	MatchLabels      map[string]string `json:"matchLabels"`
	MatchExpressions []struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values"`
	} `json:"matchExpressions"`
}

// String writes the selector in Calico's language, which the UI shows for both
// kinds of policies and ParseSelector evaluates.
func (s LabelSelector) String() string {
	var parts []string
	for _, k := range sortedKeys(s.MatchLabels) {
		parts = append(parts, fmt.Sprintf("%s == '%s'", k, s.MatchLabels[k]))
	}
	for _, e := range s.MatchExpressions {
		list := "{'" + strings.Join(e.Values, "', '") + "'}"
		switch e.Operator {
		case "In":
			parts = append(parts, e.Key+" in "+list)
		case "NotIn":
			parts = append(parts, e.Key+" not in "+list)
		case "Exists":
			parts = append(parts, "has("+e.Key+")")
		case "DoesNotExist":
			parts = append(parts, "!has("+e.Key+")")
		}
	}
	if len(parts) == 0 {
		return "all()"
	}
	return strings.Join(parts, " && ")
}

// Match returns the selector as a function.
func (s LabelSelector) Match() Selector {
	return func(l map[string]string) bool {
		if !subset(s.MatchLabels, l) {
			return false
		}
		for _, e := range s.MatchExpressions {
			v, ok := l[e.Key]
			switch e.Operator {
			case "In":
				ok = ok && slices.Contains(e.Values, v)
			case "NotIn":
				ok = !ok || !slices.Contains(e.Values, v)
			case "DoesNotExist":
				ok = !ok
			}
			if !ok {
				return false
			}
		}
		return true
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
