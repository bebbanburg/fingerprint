# fingerprint

TLS, HTTP/2 and TCP fingerprinting for Go servers. Wrap your `net.Listener` and every
request carries its client's JA4, JA3, HTTP/2 Akamai string, header order and, on Linux,
its TCP SYN fingerprint (JA4T, p0f and Satori matches).

Built for [Bebbanburg](https://github.com/bebbanburg/bebbanburg), self-hosted bot
protection, and usable on its own.

```
go get github.com/bebbanburg/fingerprint
```

## Packages

| Package | What it does |
|---|---|
| `fingerprint` | JA4 and JA3 from a ClientHello, plus a resumption-stable JA4. Key share tells. HTTP/1 and HTTP/2 sniffer: Akamai string, pseudo-header order, header order, HEADERS priority. |
| `fingerprint/tcp` | Parses a raw SYN. JA4T. Matches p0f and Satori signatures to an OS or tool. |
| `fingerprint/listener` | A `net.Listener` that ends TLS itself and records all of the above per connection. Sheds handshakes under load and has a pre-TLS admit hook. |

## Usage

```go
lc := net.ListenConfig{Control: listener.ListenControl} // keeps the SYN on Linux
ln, _ := lc.Listen(ctx, "tcp", ":443")
fl := listener.New(ln, tlsConfig)

var protos http.Protocols
protos.SetHTTP1(true)
protos.SetUnencryptedHTTP2(true) // the listener already ended TLS

srv := &http.Server{
	Protocols:   &protos,
	ConnContext: listener.WithState,
	Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := listener.FromContext(r.Context())
		fmt.Fprintln(w, "ja4", st.TLS().JA4.Full)
		if h := st.HTTP(); h != nil {
			fmt.Fprintln(w, "http2", h.Akamai, h.PseudoOrder)
		}
		if syn := st.SYN(); syn != nil {
			fmt.Fprintln(w, "ja4t", syn.JA4T())
		}
	}),
}
srv.Serve(fl)
```

The listener hands `net/http` already-decrypted connections, which is why the server
enables unencrypted HTTP/2. To classify SYNs, build a `tcp.Index` from p0f or Satori
signatures (`tcp.ParseP0f`, `tcp.ParseSatori`, `tcp.NewIndex`) and call `Classify`.

## Platforms

TLS and HTTP fingerprints work everywhere Go runs. SYN capture uses `TCP_SAVE_SYN` and
is Linux only (`listener.SYNCaptureSupported`).

## Licenses

MIT. JA4 is FoxIO's specification under BSD 3-Clause, implemented here from the spec.
JA4T is part of JA4+ and covered by the
[FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md),
which permits non-commercial use; commercial use of JA4T needs a license from FoxIO.
