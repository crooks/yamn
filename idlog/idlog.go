package idlog

import (
	"errors"
	"github.com/syndtr/goleveldb/leveldb"
	"time"
)

type IDLog struct {
	db       *leveldb.DB   // A level DB instance
	validity time.Duration // Days before an entry is expired
}

// NewIDLog opens the ID log in filename, whose entries are valid for days.
// The database can be open in only one process at a time: a second one
// gets the lock error.
func NewIDLog(filename string, days int) (*IDLog, error) {
	if days < 1 {
		return nil, errors.New("invalid validity days, must be 1 or more")
	}
	iddb, err := leveldb.OpenFile(filename, nil)
	if err != nil {
		return nil, err
	}
	return &IDLog{
		db:       iddb,
		validity: time.Duration(24*days) * time.Hour,
	}, nil
}

func (i *IDLog) Close() {
	i.db.Close()
}

// Unique tests the existence of a key and inserts it if it's not there.
// The data inserted is a Gob'd expiry date.  After an error it isn't known
// whether the key is unique, and nothing is recorded.  Once a write has
// failed, goleveldb refuses all others until the database is opened again.
func (i *IDLog) Unique(key []byte) (unique bool, err error) {
	_, err = i.db.Get(key, nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		// This condition indicates we don't know this key
		err = i.put(key)
		return err == nil, err
	}
	// Without an error the DB already contains the key: we've already
	// processed this packet and don't want to process it again.
	return false, err
}

// Forget deletes key, so a packet that couldn't be processed because of a
// local error can be processed again.
func (i *IDLog) Forget(key []byte) error {
	return i.db.Delete(key, nil)
}

// put stores key with an expiry date one validity period from now.
func (i *IDLog) put(key []byte) error {
	insertTimestamp, err := time.Now().Add(i.validity).GobEncode()
	if err != nil {
		return err
	}
	return i.db.Put(key, insertTimestamp, nil)
}

// Expire deletes expired entries.  An entry whose expiry date can't be
// read gets a new one, a full validity period from now, so its packet ID
// stays known; bad counts them.
func (i *IDLog) Expire() (count, deleted, bad int) {
	var err error
	now := time.Now()
	iter := i.db.NewIterator(nil, nil)
	var timestamp time.Time
	for iter.Next() {
		key := iter.Key()
		err = timestamp.GobDecode(iter.Value())
		if err != nil {
			if err = i.put(key); err != nil {
				panic(err)
			}
			bad++
			count++
			continue
		}
		if now.After(timestamp) {
			i.db.Delete(key, nil)
			deleted++
		} else {
			count++
		}
	}
	iter.Release()
	err = iter.Error()
	if err != nil {
		panic(err)
	}
	return
}
