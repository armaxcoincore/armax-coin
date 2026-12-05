package core

import bolt "go.etcd.io/bbolt"

// getStoreDB returns the store handle without holding dbMu. Only single-goroutine tests may use
// it; production code goes through acquireStoreDB and keeps the handle locked while using it.
func (bc *Blockchain) getStoreDB() (*bolt.DB, error) {
	db, release, err := bc.acquireStoreDB()
	if err != nil {
		return nil, err
	}
	release()
	return db, nil
}
