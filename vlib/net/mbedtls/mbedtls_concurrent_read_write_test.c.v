module mbedtls

import net
import os
import time

fn C.mbedtls_ssl_send_alert_message(&C.mbedtls_ssl_context, u8, u8) i32

// pattern_byte is the byte at `offset` of the stream that each side sends.
fn pattern_byte(offset int) u8 {
	return u8(offset ^ (offset >> 8) ^ (offset >> 16))
}

fn write_pattern(mut conn SSLConn, total int, chunk int) int {
	mut buf := []u8{len: chunk}
	for sent := 0; sent < total; sent += chunk {
		for i in 0 .. chunk {
			buf[i] = pattern_byte(sent + i)
		}
		conn.write(buf) or {
			eprintln('write at ${sent}: ${err}')
			return sent
		}
	}
	return total
}

// read_pattern returns how many bytes arrived before an error or a wrong byte.
fn read_pattern(mut conn SSLConn, total int) int {
	mut buf := []u8{len: 4096}
	mut got := 0
	for got < total {
		n := conn.read(mut buf) or {
			eprintln('read at ${got}: ${err}')
			return got
		}
		if n <= 0 {
			return got
		}
		for i in 0 .. n {
			if buf[i] != pattern_byte(got + i) {
				eprintln('wrong byte at ${got + i}')
				return got + i
			}
		}
		got += n
	}
	return got
}

fn accept_for_concurrent_test(mut listener SSLListener) &SSLConn {
	return listener.accept() or { panic(err) }
}

fn connected_pair(mut listener SSLListener) !(&SSLConn, &SSLConn) {
	port := net.addr_from_socket_handle(listener.server_fd.fd)!.port()!
	accepted := spawn accept_for_concurrent_test(mut listener)
	mut client := new_ssl_conn(validate: false)!
	client.dial('127.0.0.1', port)!
	server := accepted.wait()
	// Small buffers make the writers wait after little data.
	for handle in [client.handle, server.handle] {
		mut socket := net.tcp_socket_from_handle_raw(handle)
		socket.set_option_int(.send_buf_size, 32 * 1024)!
		socket.set_option_int(.receive_buf_size, 32 * 1024)!
	}
	return client, server
}

fn new_concurrent_test_listener() !&SSLListener {
	cert_dir := os.join_path(@VMODROOT, 'examples', 'ssl_server', 'cert')
	return new_ssl_listener('127.0.0.1:0', SSLConnectConfig{
		cert:         os.join_path(cert_dir, 'server.crt')
		cert_key:     os.join_path(cert_dir, 'server.key')
		read_timeout: 20 * time.second
	})
}

fn check_both_directions(total int, chunk int) ! {
	mut listener := new_concurrent_test_listener()!
	defer { listener.shutdown() or {} }
	mut client, mut server := connected_pair(mut listener)!
	defer {
		client.shutdown() or {}
		server.shutdown() or {}
	}
	client.set_read_timeout(20 * time.second)
	client_reader := spawn read_pattern(mut client, total)
	server_reader := spawn read_pattern(mut server, total)
	client_writer := spawn write_pattern(mut client, total, chunk)
	server_writer := spawn write_pattern(mut server, total, chunk)
	assert client_writer.wait() == total
	assert server_writer.wait() == total
	assert client_reader.wait() == total
	assert server_reader.wait() == total
}

// Every small write used to change the callbacks that the reader was using.
fn test_one_thread_reads_while_another_writes_small_messages() {
	check_both_directions(50_000 * 16, 16)!
}

// Both sides fill their socket buffers, so a writer that waits must let its reader go on.
fn test_both_sides_write_more_than_the_socket_buffers_hold() {
	check_both_directions(2 * 1024 * 1024, 1024 * 1024)!
}

// has_waiting_record needs io_mu.
fn has_waiting_record(conn &SSLConn) bool {
	return C.v_mbedtls_ssl_has_pending_output(&conn.ssl) != 0
}

// A read that sends an alert first sends the record that a waiting writer left behind.
// The writer must not send these bytes a second time.
fn test_a_record_that_the_reader_sent_is_not_sent_again() {
	mut listener := new_concurrent_test_listener()!
	defer { listener.shutdown() or {} }
	mut client, mut server := connected_pair(mut listener)!
	defer {
		client.shutdown() or {}
		server.shutdown() or {}
	}
	total := 2 * 1024 * 1024
	writer := spawn write_pattern(mut client, total, total)
	for {
		client.io_mu.lock()
		if has_waiting_record(client) {
			break
		}
		client.io_mu.unlock()
		time.sleep(time.millisecond)
	}
	// The writer waits for the socket now, and cannot go on before io_mu is released.
	mut buf := []u8{len: 4096}
	mut got := 0
	for has_waiting_record(client) {
		n := server.read(mut buf)!
		for i in 0 .. n {
			assert buf[i] == pattern_byte(got + i)
		}
		got += n
		// 1 is a warning, 100 is no_renegotiation: the alert that a read can send.
		C.mbedtls_ssl_send_alert_message(&client.ssl, 1, 100)
	}
	client.io_mu.unlock()
	for got < total {
		n := server.read(mut buf)!
		for i in 0 .. n {
			assert buf[i] == pattern_byte(got + i), 'offset ${got + i}'
		}
		got += n
	}
	assert writer.wait() == total
}
