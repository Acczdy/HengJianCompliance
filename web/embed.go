package web

import "embed"

//go:embed index.html styles.css logo.svg js/*.js
var FS embed.FS
