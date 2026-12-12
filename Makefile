SHELL   := /bin/bash
BIN     := bin/keyrot
COMPOSE := docker compose -f lab/docker-compose.yml
GO_SRC  := $(shell find cmd internal -name '*.go' 2>/dev/null) go.mod go.sum

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-24s\033[0m %s\n",$$1,$$2}'

# ---------------------------------------------------------------- build / test
$(BIN): $(GO_SRC)
	go build -o $(BIN) ./cmd/keyrot

.PHONY: build
build: $(BIN) ## Build the keyrot CLI into bin/

.PHONY: test
test: ## Run unit tests
	go test ./...

.PHONY: test-integration
test-integration: build ## Run integration tests against the running lab (make lab-up first)
	go test -tags integration -count=1 -v ./test/...

.PHONY: check-keys
check-keys: ## Fail if private key material is in git history or key files are tracked
	./scripts/check-no-keys.sh

.PHONY: lint
lint: ## go vet + gofmt check
	go vet ./...
	@test -z "$$(gofmt -l cmd internal)" || (gofmt -l cmd internal; echo "gofmt needed"; exit 1)

# ---------------------------------------------------------------- lab
.PHONY: lab-up
lab-up: ## Start the vendor containers (3 SFTP, 1 FTPS) and seed keys, certificates and pins
	$(COMPOSE) up -d --build --wait
	./lab/bootstrap.sh

.PHONY: lab-bootstrap
lab-bootstrap: ## Re-seed the running lab to its initial state (keeps client key files)
	./lab/bootstrap.sh

.PHONY: lab-down
lab-down: ## Stop the lab (keeps volumes)
	$(COMPOSE) down

.PHONY: lab-reset
lab-reset: ## Destroy lab volumes, client keys and keyrot state, then start fresh
	$(COMPOSE) down -v
	rm -rf lab/.keys .keyrot
	$(MAKE) lab-up

.PHONY: lab-logs
lab-logs: ## Tail sshd/vsftpd logs from all vendors
	$(COMPOSE) logs -f --tail=50

# ---------------------------------------------------------------- world (inbound, real MFT)
# Partners log in to OUR gateway: SFTPGo (a real MFT product) standing in for Axway SecureTransport.
# Use with:  ./bin/keyrot -i world/inventory.yaml gateway scan | gateway audit
.PHONY: world-up
world-up: build ## Start the world: SFTPGo gateway (:2400 SFTP, :8400 API/WebAdmin) + seeded partner accounts
	./world/world.sh up

.PHONY: test-world
test-world: build ## Run the world tests against the running gateway (make world-up first)
	go test -tags world -count=1 -v ./test/world/...

.PHONY: test-campaign
test-campaign: build ## Long world test (~10 real min): keyrot runs a whole inbound key change for Cobalt
	KEYROT_WORLD_LONG=1 go test -tags world -count=1 -v -timeout 20m -run TestCampaign ./test/world/...

.PHONY: test-outbound
test-outbound: build ## Long world test (~16 real min): keyrot changes OUR key on three vendors' servers
	KEYROT_WORLD_LONG=1 go test -tags world -count=1 -v -timeout 30m -run TestOutboundCampaign ./test/world/...

.PHONY: world-campaign
world-campaign: build ## Demo: reseed, start key changes (every due partner + Cobalt, Echo), drive them until Ctrl-C
	./world/world.sh seed
	./bin/keyrot -i world/inventory.yaml campaign start
	./bin/keyrot -i world/inventory.yaml campaign start --account cobalt,echo
	@echo "Score it at any time, from another terminal:  make world-score"
	@echo "Borealis will ask whether the request is genuine. Answer it as a person, from another terminal:"
	@echo "  ./bin/keyrot -i world/inventory.yaml campaign reply borealis \"Confirmed by phone with your support desk.\""
	@echo "Watch: ./bin/keyrot -i world/inventory.yaml campaign status"
	./bin/keyrot -i world/inventory.yaml campaign run --every 1s

.PHONY: world
world: build ## Run a scenario pack start to scorecard: make world SCENARIO=calm|bank-freeze|bad-partner-week|inbound-migration
	@test -n "$(SCENARIO)" || { echo "usage: make world SCENARIO=<name>  (world/scenarios/*.yaml)"; exit 2; }
	./world/world.sh run $(SCENARIO)

.PHONY: world-score
world-score: ## The referee's scorecard: what the partners saw (exit 2 on FAIL); keyrot's records are not used
	@go build -o bin/keyrot-world ./cmd/keyrot-world
	./bin/keyrot-world score

.PHONY: world-seed
world-seed: ## Re-seed the gateway's partner accounts to their starting state (keeps partner keys)
	./world/world.sh seed

.PHONY: world-down
world-down: ## Stop the world (keeps the gateway's database)
	./world/world.sh down

.PHONY: world-reset
world-reset: ## Destroy the gateway, partner keys and keyrot's world state, then start fresh
	./world/world.sh reset

# ---------------------------------------------------------------- fleet (20 more vendors)
# Separate compose project, inventory, keys and state: the 4-vendor lab is untouched.
# Use with:  ./bin/keyrot -i lab/fleet/inventory.yaml <command>
.PHONY: fleet-up
fleet-up: build ## Start the 20-vendor fleet (16 SFTP :2301-2316, 4 FTPS :2317-2320) and seed it
	./lab/fleet/fleet.sh up

.PHONY: fleet-seed
fleet-seed: ## Re-seed the fleet to its starting state (keeps client key files)
	./lab/fleet/fleet.sh seed

.PHONY: fleet-down
fleet-down: ## Stop the fleet (keeps volumes)
	./lab/fleet/fleet.sh down

.PHONY: fleet-reset
fleet-reset: ## Destroy fleet volumes, keys and state, then start fresh
	./lab/fleet/fleet.sh reset

FLEET_HOST ?= fleet-09
.PHONY: fleet-break
fleet-break: ## Fault injection: chmod 777 ~/.ssh on FLEET_HOST (default fleet-09) so StrictModes rejects all keys
	./lab/fleet/fleet.sh break $(FLEET_HOST)

.PHONY: prove-delivery
prove-delivery: build ## Rotate FLEET_HOST (default fleet-04), then deliver a file with OpenSSH + the new key and check it in the container
	./scripts/prove-delivery.sh $(if $(filter command line,$(origin FLEET_HOST)),$(FLEET_HOST),fleet-04)

.PHONY: fleet-fix
fleet-fix: ## Undo fleet-break (fleet-seed also undoes it)
	./lab/fleet/fleet.sh fix $(FLEET_HOST)

# ---------------------------------------------------------------- demo
.PHONY: demo
demo: build ## End-to-end demo: reset -> scan -> audit -> rotate-all (+ live transfers) -> report
	./scripts/demo.sh

.PHONY: demo-gif
demo-gif: build ## Re-record docs/demo.gif with vhs (lab must be up)
	vhs docs/demo.tape

# ---------------------------------------------------------------- scenarios
.PHONY: rotate-all
rotate-all: build ## Rotate every endpoint (concurrency 2, respects rotation windows)
	./$(BIN) rotate --all --concurrency 2

.PHONY: ansible-check
ansible-check: ## Ansible rotation in --check mode (no changes)
	cd ansible && ansible-playbook rotate.yml --check

.PHONY: ansible-rotate
ansible-rotate: ## Rotate every vendor with the Ansible playbook
	cd ansible && ansible-playbook rotate.yml

.PHONY: ansible-drill
ansible-drill: build ## Ansible rollback drill on vendor-a (fails after VERIFY_REVOKED, must roll back cleanly)
	@if (cd ansible && ansible-playbook rotate.yml --limit vendor-a -e drill_fail_at=VERIFY_REVOKED); then \
	  echo "drill should have failed and rolled back"; exit 1; fi
	./$(BIN) transfer --host vendor-a

.PHONY: break-vendor-c
break-vendor-c: ## Fault injection: chmod 777 vendor-c's ~/.ssh so sshd StrictModes rejects all keys
	docker exec -u svc_edt keyrot-vendor-c chmod 777 /config/.ssh
	@echo "vendor-c: ~/.ssh is now 0777 (no restart: the image's init would silently repair it)"

.PHONY: fix-vendor-c
fix-vendor-c: ## Undo break-vendor-c (chmod 700 ~/.ssh)
	docker exec -u svc_edt keyrot-vendor-c chmod 700 /config/.ssh

.PHONY: rotate-vendor-b-hostkey
rotate-vendor-b-hostkey: ## Scenario: vendor-b regenerates its SSH *server* host keys, then restarts sshd
	docker exec keyrot-vendor-b sh -c 'cd /config/ssh_host_keys && for t in rsa ecdsa ed25519; do \
	  echo y | ssh-keygen -q -N "" -t $$t -f ssh_host_$${t}_key >/dev/null; done && chown svc_edt *'
	docker restart keyrot-vendor-b >/dev/null
	@until [ "$$(docker inspect -f '{{.State.Health.Status}}' keyrot-vendor-b)" = healthy ]; do sleep 1; done
	@echo "vendor-b has NEW host keys. Fingerprints as the vendor would send them out of band:"
	@docker exec keyrot-vendor-b sh -c 'for f in /config/ssh_host_keys/*.pub; do ssh-keygen -lf $$f; done'

.PHONY: rotate-vendor-d-servercert
rotate-vendor-d-servercert: ## Scenario: vendor-d replaces its FTPS server certificate (new key) - keyrot must fail closed
	docker exec keyrot-vendor-d sh -c 'cd /var/lib/vendor/tls && openssl req -x509 -newkey ec \
	  -pkeyopt ec_paramgen_curve:P-256 -nodes -days 397 -subj "/CN=ftps.delta-logistics.example/O=Delta Logistics" \
	  -keyout server.key.new -out server.crt.new 2>/dev/null && chmod 600 server.key.new \
	  && mv -f server.key.new server.key && mv -f server.crt.new server.crt'

.PHONY: vendor-d-pin
vendor-d-pin: ## Print vendor-d's FTPS server certificate pin, read out of band (docker exec)
	@docker exec keyrot-vendor-d sh -c 'openssl x509 -in /var/lib/vendor/tls/server.crt -pubkey -noout \
	  | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A' | tr -d '=' | awk '{print "SHA256:" $$0}'


# ---------------------------------------------------------------- AWS Transfer Family (Slice 6)
# COST WARNING: a Transfer Family server bills hourly while it exists. Always `make aws-down`.
TF := terraform -chdir=terraform/aws

.PHONY: aws-lambda-build
aws-lambda-build: ## Build the audit Lambda (linux/arm64) into terraform/aws/build/
	mkdir -p terraform/aws/build
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -tags lambda.norpc -trimpath -o terraform/aws/build/bootstrap ./cmd/keyrot-lambda
	cd terraform/aws/build && zip -q -j keyrot-lambda.zip bootstrap

.PHONY: aws-validate
aws-validate: ## terraform init (no backend) + validate + fmt check - no AWS calls, no cost
	$(TF) init -backend=false -input=false >/dev/null
	$(TF) validate
	$(TF) fmt -check -recursive

.PHONY: aws-plan
aws-plan: aws-lambda-build ## terraform plan (needs AWS credentials; creates nothing)
	$(TF) init -input=false >/dev/null
	$(TF) plan

.PHONY: aws-up
aws-up: aws-lambda-build ## CREATE the AWS resources (BILLED HOURLY) - asks for confirmation
	@echo "This creates an AWS Transfer Family server, which is billed per hour until 'make aws-down'."
	@read -r -p "Type 'yes' to continue: " ans && [ "$$ans" = yes ]
	$(TF) init -input=false >/dev/null
	$(TF) apply
	./terraform/aws/render-inventory.sh > inventory.aws.yaml
	@echo "Next: make aws-seed-key && make aws-trust, then ./bin/keyrot -i inventory.aws.yaml rotate --host aws-transfer"

.PHONY: aws-seed-key
aws-seed-key: build ## Generate the first client key for the AWS user and import it (aws CLI)
	./terraform/aws/seed-key.sh

.PHONY: aws-trust
aws-trust: build ## Pin the server host key using the fingerprint from the AWS API (trusted channel)
	./bin/keyrot -i inventory.aws.yaml hostkey accept --host aws-transfer \
	  --fingerprint "$$($(TF) output -raw host_key_fingerprint)" --ticket terraform-output

.PHONY: aws-down
aws-down: ## DESTROY all AWS resources (stops the hourly Transfer Family charge)
	$(TF) destroy

# ---------------------------------------------------------------- AWS Systems Manager (optional)
# Registers the lab container internal-gw as an SSM hybrid node. No hourly charge: Run Command
# on hybrid nodes is pay-per-use (about $0.002 per command; a rotation is a cent or two).
TF_SSM := terraform -chdir=terraform/ssm

.PHONY: ssm-validate
ssm-validate: ## terraform validate + fmt check for the SSM lab - no AWS calls
	$(TF_SSM) init -backend=false -input=false >/dev/null
	$(TF_SSM) validate
	$(TF_SSM) fmt -check

.PHONY: ssm-up
ssm-up: build ## Create the SSM role + activation, start internal-gw and register it (needs AWS credentials)
	$(TF_SSM) init -input=false >/dev/null
	$(TF_SSM) apply
	./lab/ssm/up.sh

.PHONY: ssm-down
ssm-down: ## Deregister internal-gw, remove it, destroy the SSM role + activation
	./lab/ssm/down.sh
	$(TF_SSM) destroy

.PHONY: clean
clean: ## Remove build output
	rm -rf bin
