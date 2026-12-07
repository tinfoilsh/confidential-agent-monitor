// Package migrate upgrades what older versions of the Perimeter stored.
package migrate

// Document upgrades a stored document of any supported version to the current one, checking its policies against facts of type F.
func Document[F any](plain []byte) ([]byte, *Migration, error) {
	plain, err := upgradeV2(plain)
	if err == nil {
		plain, err = upgradeV3(plain)
	}
	if err != nil {
		return nil, nil, err
	}
	plain, migration, err := upgradeV4[F](plain)
	if err != nil {
		return nil, nil, err
	}
	return upgradeV5(plain, migration)
}
