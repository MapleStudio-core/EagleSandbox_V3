# EagleSandbox build convenience targets.
# The Go control plane builds on any platform; the C++ agent targets Windows.

BINDIR ?= bin

.PHONY: all server cli test agent agent-cross gen reanalyze clean

all: server cli

server:
	go build -o $(BINDIR)/eagle-server ./cmd/eagle-server

cli:
	go build -o $(BINDIR)/eagle-cli ./cmd/eagle-cli

test:
	go test ./...

# Regenerate the ATT&CK rule library from the auditable JSON catalog.
# Output: internal/attackdb/data/*.json (embedded via go:embed; >=12000 rules).
# The catalog itself lives in tools/attackdb_catalog/ and is plain, reviewable JSON.
gen:
	python3 tools/gen_attack_rules.py --check
	python3 tools/gen_attack_rules.py --count

# Map a third-party (e.g. Anheng) report into EagleSandbox events for offline re-analysis.
reanalyze:
	python3 tools/reanalyze.py \
		--in  tools/samples/anheng_eaglesandbox_report.json \
		--out tools/samples/eaglesandbox_eagle_events.json

# Native Windows build (run inside a Windows + Visual Studio / MinGW env)
agent:
	cd agent && cmake -B build && cmake --build build --config Release

# Cross-compile from Linux (MinGW-w64). Uses explicit compiler variables so it
# works whether or not the distro ships the cmake wrapper script.
agent-cross:
	cmake -B agent/build-mingw -DCMAKE_SYSTEM_NAME=Windows \
		-DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc \
		-DCMAKE_CXX_COMPILER=x86_64-w64-mingw32-g++ agent
	cmake --build agent/build-mingw

clean:
	rm -rf $(BINDIR) agent/build agent/build-mingw tools/samples/eaglesandbox_eagle_events.json
