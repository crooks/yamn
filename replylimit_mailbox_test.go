package main

import (
	"fmt"
	"strings"
	"testing"
)

// TestReplyLimitMailbox checks that forged From addresses with different
// +tags get at most maxPerMailbox replies a day into one inbox, while other
// mailboxes are unaffected.
func TestReplyLimitMailbox(t *testing.T) {
	l := newReplyLimiter()
	for i := 1; i <= 32; i++ {
		a := fmt.Sprintf("victim+%d@example.invalid", i)
		if !l.allowed(a) {
			t.Fatalf("%s refused after %d replies to the mailbox", a, i-1)
		}
		if err := l.record(a); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []string{"victim+33@example.invalid", "Victim+x@Example.invalid", "victim@example.invalid"} {
		if l.allowed(a) {
			t.Errorf("%s allowed after 32 replies to the mailbox", a)
		}
	}
	for _, a := range []string{"other+1@example.invalid", "victim@other.invalid", "victim-1@example.invalid"} {
		if !l.allowed(a) {
			t.Errorf("%s refused, another mailbox", a)
		}
	}
}

// TestReplyLimitOnionSubdomain checks that .onion subdomains share one
// mailbox cap with their base .onion host.
func TestReplyLimitOnionSubdomain(t *testing.T) {
	onion := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2.onion"
	other := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2.onion"
	l := newReplyLimiter()
	for i := 1; i <= 32; i++ {
		a := fmt.Sprintf("victim@s%d.%s", i, onion)
		if !l.allowed(a) {
			t.Fatalf("%s refused after %d replies", a, i-1)
		}
		if err := l.record(a); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []string{
		"victim@s33." + onion,
		"victim@a.b." + onion,
		"Victim@S34." + strings.ToUpper(onion),
		"victim+tag@s35." + onion,
		"victim@" + onion,
	} {
		if l.allowed(a) {
			t.Errorf("%s allowed after 32 replies to the .onion mailbox", a)
		}
	}
	for _, a := range []string{"other@s1." + onion, "victim@s1." + other} {
		if !l.allowed(a) {
			t.Errorf("%s refused, another mailbox", a)
		}
	}
}
