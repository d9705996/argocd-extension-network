FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go vet ./... && go test ./... && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/calico-argocd-backend .

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/calico-argocd-backend /calico-argocd-backend
USER 65532:65532
EXPOSE 8080 8081
ENTRYPOINT ["/calico-argocd-backend"]
