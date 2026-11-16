package game

import (
	"embed"
	"fmt"
)

// challengeArtifacts are developer-built binaries. The public packaging step
// includes only these binaries, not the intentionally vulnerable C sources.
//
//go:embed artifacts/*
var challengeArtifacts embed.FS

func Artifact(name string) ([]byte, error) {
	b, err := challengeArtifacts.ReadFile("artifacts/" + name)
	if err != nil {
		return nil, fmt.Errorf("challenge artifact %q: %w", name, err)
	}
	return b, nil
}
