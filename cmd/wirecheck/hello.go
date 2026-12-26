package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

var errNotHello = errors.New("not a ClientHello")

// Extensions whose body is not the same on every connection, or reads better taken apart.
const (
	extServerName    = 0
	extGroups        = 10
	extSigAlgs       = 13
	extTicket        = 35
	extPreSharedKey  = 41
	extVersions      = 43
	extKeyShare      = 51
	extEncryptedName = 0xfe0d
)

// describe turns the record holding a ClientHello into its features, one value to a name. What a
// browser draws afresh for each connection is left out: random values, keys, which GREASE value it
// used, how long the encrypted name's payload is and what order the extensions come in. Everything
// else is in, an extension this program has never heard of included.
func describe(record []byte) (map[string]string, error) {
	in := cryptobyte.String(record)
	var kind, helloType uint8
	var recordVersion, version uint16
	var body, hello, random, session, ciphers, compression, exts cryptobyte.String
	if !in.ReadUint8(&kind) || kind != 22 || !in.ReadUint16(&recordVersion) || !in.ReadUint16LengthPrefixed(&body) ||
		!body.ReadUint8(&helloType) || helloType != 1 || !body.ReadUint24LengthPrefixed(&hello) || !body.Empty() ||
		!hello.ReadUint16(&version) || !hello.ReadBytes((*[]byte)(&random), 32) ||
		!hello.ReadUint8LengthPrefixed(&session) || !hello.ReadUint16LengthPrefixed(&ciphers) ||
		!hello.ReadUint8LengthPrefixed(&compression) || !hello.ReadUint16LengthPrefixed(&exts) || !hello.Empty() {
		return nil, errNotHello
	}
	m := map[string]string{
		"record version": fmt.Sprintf("%04x", recordVersion),
		"version":        fmt.Sprintf("%04x", version),
		"session id":     fmt.Sprintf("%d bytes", len(session)),
		"ciphers":        codes(ciphers),
		"compression":    fmt.Sprintf("%x", []byte(compression)),
	}
	var ids []string
	greased := 0
	for !exts.Empty() {
		var id uint16
		var ext cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&ext) {
			return nil, errNotHello
		}
		name := code(id)
		ids = append(ids, name)
		if name == grease {
			greased++
			name = fmt.Sprintf("%s %d", grease, greased)
		}
		value, ok := describeExtension(id, ext)
		if !ok {
			return nil, fmt.Errorf("%w: extension %s", errNotHello, name)
		}
		m["extension "+name] = value
	}
	if len(ids) == 0 {
		return nil, errNotHello
	}
	m["first extension"], m["last extension"] = ids[0], ids[len(ids)-1]
	slices.Sort(ids)
	m["extensions"] = strings.Join(ids, " ")
	return m, nil
}

func describeExtension(id uint16, ext cryptobyte.String) (value string, ok bool) {
	var list cryptobyte.String
	switch id {
	case extServerName:
		return "a name", true
	case extTicket, extPreSharedKey:
		return fmt.Sprintf("%d bytes", len(ext)), true
	case extGroups, extSigAlgs:
		ok = ext.ReadUint16LengthPrefixed(&list) && ext.Empty()
		return codes(list), ok
	case extVersions:
		ok = ext.ReadUint8LengthPrefixed(&list) && ext.Empty()
		return codes(list), ok
	case extKeyShare:
		if !ext.ReadUint16LengthPrefixed(&list) || !ext.Empty() {
			return "", false
		}
		var shares []string
		for !list.Empty() {
			var group uint16
			var key cryptobyte.String
			if !list.ReadUint16(&group) || !list.ReadUint16LengthPrefixed(&key) {
				return "", false
			}
			shares = append(shares, fmt.Sprintf("%s:%d", code(group), len(key)))
		}
		return strings.Join(shares, " "), true
	case extEncryptedName:
		var side, config uint8
		var kdf, aead uint16
		var key, payload cryptobyte.String
		ok = ext.ReadUint8(&side) && ext.ReadUint16(&kdf) && ext.ReadUint16(&aead) && ext.ReadUint8(&config) &&
			ext.ReadUint16LengthPrefixed(&key) && ext.ReadUint16LengthPrefixed(&payload) && ext.Empty()
		return fmt.Sprintf("type %d, kdf %04x, aead %04x, %d-byte key", side, kdf, aead, len(key)), ok
	}
	return fmt.Sprintf("%x", []byte(ext)), true
}

const grease = "GREASE"

// code names one 16-bit code point, taking the sixteen GREASE ones (RFC 8701) for one.
func code(v uint16) string {
	if v&0x0f0f == 0x0a0a && v>>8 == v&0xff {
		return grease
	}
	return fmt.Sprintf("%04x", v)
}

func codes(s cryptobyte.String) string {
	var out []string
	for !s.Empty() {
		var v uint16
		if !s.ReadUint16(&v) {
			return "odd length"
		}
		out = append(out, code(v))
	}
	return strings.Join(out, " ")
}

// differences says how a lane's ClientHello differs from a browser's, one line to a feature.
func differences(browser, lane map[string]string) []string {
	names := map[string]bool{}
	for k := range browser {
		names[k] = true
	}
	for k := range lane {
		names[k] = true
	}
	var out []string
	for k := range names {
		b, inBrowser := browser[k]
		l, inLane := lane[k]
		switch {
		case !inLane:
			out = append(out, fmt.Sprintf("%s: the browser sends %q, a lane nothing", k, b))
		case !inBrowser:
			out = append(out, fmt.Sprintf("%s: a lane sends %q, the browser nothing", k, l))
		case b != l:
			out = append(out, fmt.Sprintf("%s: the browser sends %q, a lane %q", k, b, l))
		}
	}
	slices.Sort(out)
	return out
}
