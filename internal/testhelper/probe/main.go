// Command probe performs controlled stdlib-only integration probes.
package main

import (
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: probe tcp|unix|zlib target [payload]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "tcp":
		err = exchange("tcp", os.Args[2], "")
	case "unix":
		payload := "BLINDFOLD_FAKE_PING"
		if len(os.Args) == 4 {
			payload = os.Args[3]
		}
		err = exchange("unix", os.Args[2], payload)
	case "zlib":
		err = decompress(os.Args[2])
	default:
		err = fmt.Errorf("unsupported probe %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func exchange(network, address, payload string) error {
	connection, err := net.DialTimeout(network, address, 2*time.Second)
	if err != nil {
		return fmt.Errorf("connect %s: %w", address, err)
	}
	if payload != "" {
		if _, err := io.WriteString(connection, payload); err != nil {
			return errors.Join(fmt.Errorf("write probe: %w", err), connection.Close())
		}
	}
	if err := connection.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return errors.Join(err, connection.Close())
	}
	_, readErr := io.Copy(os.Stdout, connection)
	closeErr := connection.Close()
	if readErr != nil {
		readErr = fmt.Errorf("read probe: %w", readErr)
	}
	return errors.Join(readErr, closeErr)
}

func decompress(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open object: %w", err)
	}
	reader, err := zlib.NewReader(file)
	if err != nil {
		return errors.Join(fmt.Errorf("open zlib object: %w", err), file.Close())
	}
	_, copyErr := io.Copy(os.Stdout, reader)
	readerCloseErr := reader.Close()
	fileCloseErr := file.Close()
	return errors.Join(copyErr, readerCloseErr, fileCloseErr)
}
