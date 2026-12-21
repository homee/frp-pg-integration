// Copyright 2026 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

type fakeLookup struct {
	users map[string]string
	err   error
	calls int
}

func (f *fakeLookup) LookupUser(_ context.Context, blob []byte) (string, bool, error) {
	f.calls++
	if f.err != nil {
		return "", false, f.err
	}
	user, ok := f.users[string(blob)]
	return user, ok, nil
}

func (f *fakeLookup) Close() {}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func writeKeysFile(t *testing.T, key ssh.PublicKey, user string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authorized_keys")
	line := string(ssh.MarshalAuthorizedKey(key))
	line = line[:len(line)-1] + " " + user + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLookupUserAsksFileBeforeDatabase(t *testing.T) {
	fixed, other := newKey(t), newKey(t)
	file := writeKeysFile(t, fixed, "bridge")
	db := &fakeLookup{users: map[string]string{string(other.Marshal()): "cube"}}

	user, err := lookupUser(context.Background(), file, db, fixed)
	if err != nil || user != "bridge" {
		t.Fatalf("file key: got %q, %v; want bridge", user, err)
	}
	if db.calls != 0 {
		t.Fatalf("database asked %d times for a key the file holds", db.calls)
	}

	user, err = lookupUser(context.Background(), file, db, other)
	if err != nil || user != "cube" {
		t.Fatalf("database key: got %q, %v; want cube", user, err)
	}

	user, err = lookupUser(context.Background(), file, db, newKey(t))
	if err != nil || user != "" {
		t.Fatalf("unknown key: got %q, %v; want empty", user, err)
	}
}

func TestLookupUserUnreadableFileFallsBackToDatabase(t *testing.T) {
	key := newKey(t)
	db := &fakeLookup{users: map[string]string{string(key.Marshal()): "cube"}}
	missing := filepath.Join(t.TempDir(), "missing")

	user, err := lookupUser(context.Background(), missing, db, key)
	if err != nil || user != "cube" {
		t.Fatalf("got %q, %v; want cube", user, err)
	}

	if _, err := lookupUser(context.Background(), missing, nil, key); err == nil {
		t.Fatal("unreadable file without a database must fail the login")
	}
}

func TestLookupUserDatabaseError(t *testing.T) {
	db := &fakeLookup{err: errors.New("down")}
	if _, err := lookupUser(context.Background(), "", db, newKey(t)); err == nil {
		t.Fatal("database error must fail the login")
	}
}
