module http

import net
import net.mbedtls
import os

// A self-signed certificate for 127.0.0.1. It is not in the Windows store, so only `verify`
// can make a client trust it.
const verify_test_cert = '-----BEGIN CERTIFICATE-----
MIIBqzCCAVCgAwIBAgIUEXjrOMwxtWYkdTPyYY934qCDjFcwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWViBTQ2hhbm5lbCB2ZXJpZnkgdGVzdDAgFw0yMDAxMDEwMDAw
MDBaGA8yMDUxMDEwMTAwMDAwMFowITEfMB0GA1UEAwwWViBTQ2hhbm5lbCB2ZXJp
ZnkgdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBJcfxzwV6aa8TG9RLu6
cbW5BnzFrdLj7IcDAMdXVDgyoouonhmszzTJ0ghOcelJkBVT5AOD+sObzHGMJb0E
FXCjZDBiMB0GA1UdDgQWBBSS3ttvbR0tyq+WeynnvrmKqTWJwzAfBgNVHSMEGDAW
gBSS3ttvbR0tyq+WeynnvrmKqTWJwzAPBgNVHREECDAGhwR/AAABMA8GA1UdEwEB
/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAKvQ4BQsMerXJhav1viij3E60lPv
YzdUdIKcslPcDgWiAiEAkmUpBwxeI83h5Of1dBi3YeXHps3OOa5dGtL4frojZt4=
-----END CERTIFICATE-----'
const verify_test_key = '-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgl+7hr6XPZTy2wbFK
k/ib+/axEAOW5U7SbWpKUx6tsbuhRANCAAQSXH8c8FemmvExvUS7unG1uQZ8xa3S
4+yHAwDHV1Q4MqKLqJ4ZrM80ydIITnHpSZAVU+QDg/rDm8xxjCW9BBVw
-----END PRIVATE KEY-----'
const verify_test_other_ca = @VEXEROOT +
	'/vlib/net/websocket/tests/autobahn/fuzzing_server_wss/config/server.crt'

fn start_verify_test_server(ask_client_cert bool) !(int, thread) {
	mut port_listener := net.listen_tcp(.ip, '127.0.0.1:0')!
	port := port_listener.addr()!.port()!
	port_listener.close()!
	mut listener := mbedtls.new_ssl_listener('127.0.0.1:${port}', mbedtls.SSLConnectConfig{
		cert:                   verify_test_cert
		cert_key:               verify_test_key
		verify:                 if ask_client_cert { verify_test_cert } else { '' }
		validate:               ask_client_cert
		in_memory_verification: true
	})!
	return port, spawn serve_verify_test_connection(mut listener)
}

fn serve_verify_test_connection(mut listener mbedtls.SSLListener) {
	defer {
		listener.shutdown() or {}
	}
	mut conn := listener.accept() or { return }
	defer {
		conn.shutdown() or {}
	}
	mut buf := []u8{len: 2048}
	conn.read(mut buf) or { return }
	conn.write_string('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok') or {}
}

// fetch_with_ca sends one request to a new server over the chosen connection path.
fn fetch_with_ca(ca_path string, http2 bool, pooled bool) !Response {
	port, server := start_verify_test_server(false)!
	defer {
		server.wait()
	}
	return fetch(
		url:                      'https://127.0.0.1:${port}/'
		verify:                   ca_path
		enable_http2:             http2
		disable_connection_reuse: !pooled
		max_retries:              0
	)
}

fn test_https_trusts_the_ca_file_in_verify() {
	ca_path := os.join_path(os.vtmp_dir(), 'vschannel_verify_${os.getpid()}.pem')
	os.write_file(ca_path, verify_test_cert)!
	defer {
		os.rm(ca_path) or {}
	}
	for http2 in [false, true] {
		for pooled in [false, true] {
			resp := fetch_with_ca(ca_path, http2, pooled) or {
				assert false, 'http2: ${http2}, pooled: ${pooled}: ${err}'
				return
			}
			assert resp.body == 'ok'
		}
	}
}

fn test_https_rejects_a_server_that_the_ca_file_does_not_cover() {
	for http2 in [false, true] {
		for pooled in [false, true] {
			fetch_with_ca(verify_test_other_ca, http2, pooled) or { continue }
			assert false, 'http2: ${http2}, pooled: ${pooled}: the certificate was accepted'
		}
	}
}

// fetch_with_client_cert sends one request without `verify` to a server that asks for a
// client certificate.
fn fetch_with_client_cert(cert string, http2 bool, pooled bool) !Response {
	port, server := start_verify_test_server(true)!
	defer {
		server.wait()
	}
	return fetch(
		url:                      'https://127.0.0.1:${port}/'
		cert:                     cert
		cert_key:                 if cert == '' { '' } else { verify_test_key }
		in_memory_verification:   true
		validate:                 false
		enable_http2:             http2
		disable_connection_reuse: !pooled
		max_retries:              0
	)
}

fn test_https_sends_the_client_certificate_without_verify() {
	for http2 in [false, true] {
		for pooled in [false, true] {
			resp := fetch_with_client_cert(verify_test_cert, http2, pooled) or {
				assert false, 'http2: ${http2}, pooled: ${pooled}: ${err}'
				return
			}
			assert resp.body == 'ok'
		}
	}
	// The server does insist on a client certificate.
	fetch_with_client_cert('', false, false) or { return }
	assert false, 'the server accepted a request without a client certificate'
}
