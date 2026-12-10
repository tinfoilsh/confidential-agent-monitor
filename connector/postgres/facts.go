package postgres

type PostgresFacts struct {
	SQL string `json:"sql"`
	// Prepared is the SQL that prepared each statement SQL executes, by name.
	Prepared map[string]string `json:"prepared,omitempty"`
}

type Details struct {
	Postgres *PostgresFacts `json:"postgres,omitempty"`
}
