// flowdump prints the raw flows of the last minutes (development aid).
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

func main() {
	k, err := kube.New()
	check(err)
	c, err := goldmane.New(goldmane.Config{Addr: os.Getenv("GOLDMANE_ADDR"), ServerName: "goldmane.calico-system.svc",
		Namespace: "calico-system", Secret: "whisker-backend-key-pair", CAConfig: "goldmane-ca-bundle"}, k)
	check(err)
	flows, _, err := c.List(context.Background(), time.Now().Add(-5*time.Minute), time.Now())
	check(err)
	fmt.Println(len(flows), "flows")
	for _, f := range flows {
		fmt.Println(f)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
