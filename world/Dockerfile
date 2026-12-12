# keyrot-world: the partner bots and the ticket desk (cmd/keyrot-world), built from this repo.
# It contains no keys: each partner's directory is mounted into its own container at run time.
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/keyrot-world ./cmd/keyrot-world

FROM alpine:3.24
# tzdata: partners keep office hours in their own time zone.
RUN apk add --no-cache tzdata ca-certificates
COPY --from=build /out/keyrot-world /usr/local/bin/keyrot-world
ENTRYPOINT ["keyrot-world"]
