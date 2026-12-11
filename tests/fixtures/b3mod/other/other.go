package other

import . "example.com/b3mod/vuln"

func Dot() string { return Parse("b") } // hit: vuln.Parse (second site, dot import)
