package main

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// A lane's ClientHellos are the ones Chrome sent when wirecheck last saved them, for a page and for a
// WebSocket alike, whatever each connection draws afresh.
func TestLanesSendChromesHello(t *testing.T) {
	b, err := os.ReadFile("testdata/chrome.json")
	if err != nil {
		t.Fatal(err)
	}
	var want hellos
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	for range 8 {
		got, err := laneHellos()
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range kinds {
			for _, d := range differences(want[kind], got[kind]) {
				t.Errorf("%s: %s", kind, d)
			}
		}
		if t.Failed() {
			return
		}
	}
}

// record is a ClientHello with nothing in it but one cipher suite and exts.
func record(exts ...byte) []byte {
	b := []byte{22, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3}
	b = append(b, make([]byte, 32)...)                           // random
	b = append(b, 0, 0, 2, 0x13, 0x01, 1, 0, 0, byte(len(exts))) // session, cipher suite, compression
	b = append(b, exts...)
	b[4], b[8] = byte(len(b)-5), byte(len(b)-9) // the lengths of the record and the message
	return b
}

// An extension nobody has told this program about is a difference, on either side, and so is one whose
// body has changed.
func TestAnyOtherExtensionIsADifference(t *testing.T) {
	var got []map[string]string
	for _, b := range [][]byte{
		record(0, 23, 0, 0),
		record(0, 23, 0, 0, 0xab, 0xcd, 0, 1, 7),
		record(0, 23, 0, 0, 0xab, 0xcd, 0, 1, 8),
	} {
		m, err := describe(b)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, m)
	}
	if d := differences(got[0], got[0]); len(d) != 0 {
		t.Fatalf("a ClientHello differs from itself: %q", d)
	}
	if len(differences(got[0], got[1])) == 0 || len(differences(got[1], got[0])) == 0 {
		t.Fatal("an unknown extension went unnoticed")
	}
	if d := differences(got[1], got[2]); len(d) != 1 {
		t.Fatalf("an extension with another body: %q, want one difference", d)
	}
}

func TestDescribeRefusesWhatIsNotAHello(t *testing.T) {
	hello := record(0, 23, 0, 0)
	for n := range hello {
		if _, err := describe(hello[:n]); !errors.Is(err, errNotHello) {
			t.Fatalf("the first %d bytes of a ClientHello: %v", n, err)
		}
	}
}
