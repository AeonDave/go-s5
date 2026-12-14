module github.com/AeonDave/go-s5/bench/compare

go 1.25.0

require (
	github.com/AeonDave/go-s5 v0.0.0
	github.com/armon/go-socks5 v0.0.0-20160902184237-e75332964ef5
	github.com/things-go/go-socks5 v0.1.4
	github.com/txthinking/socks5 v0.0.0-20260601051520-339b044ab0eb
	github.com/wzshiming/socks5 v0.10.0
)

require (
	github.com/patrickmn/go-cache v2.1.0+incompatible // indirect
	github.com/txthinking/runnergroup v0.0.0-20210608031112-152c7c4432bf // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sys v0.46.0 // indirect
)

replace github.com/AeonDave/go-s5 => ../..
