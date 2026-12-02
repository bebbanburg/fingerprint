package listener_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"

	"github.com/bebbanburg/fingerprint/listener"
)

func Example() {
	var tlsConfig *tls.Config // your certificates

	lc := net.ListenConfig{Control: listener.ListenControl}
	ln, err := lc.Listen(context.Background(), "tcp", ":443")
	if err != nil {
		panic(err)
	}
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
}
