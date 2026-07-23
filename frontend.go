package main

import _ "embed"

// indexHTML is the embedded single-page web UI (HTML/CSS/JS), served at "/".
// Source lives in web/index.html so it can be edited as a real HTML file.
//
//go:embed web/index.html
var indexHTML string
