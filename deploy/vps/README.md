# Contabo VPS setup

This setup guide prepares the existing Contabo Softable VPS for the manual GitHub Actions deployment. Staging and production use separate Compose projects, environment files, databases, and blob volumes. Caddy remains installed and managed on the VPS.

## 1. Prepare the host

Install Docker Engine with the Compose plugin, `curl`, `git`, and `flock`. The deployment no longer accepts inbound SSH connections from GitHub Actions: UFW restricts SSH/TCP 22 to the administrator's home networks. The VPS polls the public deployment branches on GitHub instead.

Create root-owned directories and install the versioned Compose files, deploy helpers, and polling units as root:

```sh
sudo install -d -o root -g root -m 0755 /opt/privacylink/staging /opt/privacylink/production
sudo install -d -o root -g root -m 0755 /etc/privacylink
sudo install -o root -g root -m 0644 compose.yaml /opt/privacylink/staging/compose.yaml
sudo install -o root -g root -m 0644 compose.yaml /opt/privacylink/production/compose.yaml
sudo install -o root -g root -m 0750 deploy/vps/privacylink-deploy /usr/local/sbin/privacylink-deploy
sudo install -o root -g root -m 0750 deploy/vps/privacylink-deploy-sync /usr/local/sbin/privacylink-deploy-sync
sudo install -o root -g root -m 0644 deploy/vps/privacylink-deploy-sync@.service /etc/systemd/system/privacylink-deploy-sync@.service
sudo install -o root -g root -m 0644 deploy/vps/privacylink-deploy-sync@.timer /etc/systemd/system/privacylink-deploy-sync@.timer
sudo systemctl daemon-reload
sudo systemctl enable --now privacylink-deploy-sync@staging.timer privacylink-deploy-sync@production.timer
```

`privacylink-deploy-sync` accepts only `staging` or `production`. Every minute it fetches the matching public branch `deploy-staging` or `deploy-production` from `https://github.com/janouwehand/privacylink.git`, validates the pinned `ghcr.io/janouwehand/privacylink@sha256:...` digest in `image.txt`, skips when that branch commit was already deployed, and otherwise invokes `/usr/local/sbin/privacylink-deploy <environment> <digest>`. After a healthy deployment it records the commit under `/var/lib/privacylink-deploy/<environment>/deployed-commit` and atomically writes `/var/lib/privacylink-deploy/status/<environment>/.well-known/privacylink-deployment.json` (`{"environment":...,"image":...,"commit":...}`, mode `0644`). That public status file is how the workflow verifies the exact digest became live; it contains only the environment, public image digest, and deployment-branch commit.

The old SSH deployment account and `sudo` exception are no longer needed for deployments and can be removed after the new polling flow is verified. Do not let deployment tooling edit the root-owned Compose files or join the Docker group. The deploy helper accepts only `staging` or `production` and a digest for `ghcr.io/janouwehand/privacylink`.

Whenever `compose.yaml` or the server deploy command changes, install the reviewed version on the VPS before deploying an image that relies on it. The server deploy command removes unused PrivacyLink images after a healthy deployment. Docker keeps any PrivacyLink image still used by either the staging or production containers.

## 2. Create environment files

Create `/etc/privacylink/staging.env` and `/etc/privacylink/production.env` as root-owned files with mode `0600`. Each file must define:

- Independent values for `POSTGRES_PASSWORD`, `PRIVACYLINK_PASSWORD_PEPPER`, `PRIVACYLINK_AUDIT_HASH_KEY`, and `PRIVACYLINK_CREATE_PROOF_HMAC_KEY`. Generate unique values per environment. The audit key must contain at least 32 random bytes in Base64; the create-proof HMAC key must contain exactly 32 random bytes in Base64 and be shared by all API instances for that environment. Set `PRIVACYLINK_CREATE_PROOF_DIFFICULTY_BITS` to a calibrated integer from 1 to 24 (the checked-in value 17 is provisional pending supported-phone and concurrent-CPU measurements).
- `ASPNETCORE_ENVIRONMENT=Production`.
- `PRIVACYLINK_ALLOWED_HOSTS=plstaging.softable.nl` for staging and `PRIVACYLINK_ALLOWED_HOSTS=privacylink.nl` for production.
- `PRIVACYLINK_REQUIRE_HTTPS=false`, because Caddy terminates HTTPS and forwards to the loopback-only HTTP port.
- `PRIVACYLINK_BIND_ADDRESS=127.0.0.1` and a distinct `PRIVACYLINK_HTTP_PORT`: `8081` for staging and `8080` for production.
- `PRIVACYLINK_TRUSTED_PROXY_0` set to the exact proxy address the API container sees. Determine this for each Compose network on the VPS; do not guess or trust a whole subnet.

Use separate project names `privacylink-staging` and `privacylink-production`. The deploy command supplies the project name and image digest when running Compose. Never copy production environment values into staging.

## 3. Configure Caddy

Review `deploy/Caddyfile` and merge its site blocks into the existing Caddy configuration. The checked-in blocks add a `handle /.well-known/privacylink-deployment.json` route that serves the status file from `/var/lib/privacylink-deploy/status/<environment>` before proxying everything else to the application. Verify the loopback ports match each environment file. Validate and reload the existing Caddy service using the VPS's service manager. Caddy should serve staging and `privacylink.nl`, and permanently redirect `privacylink.eu` to the matching path on `privacylink.nl`.

The DNS A and AAAA records for `plstaging.softable.nl` are already configured. Confirm production records for `privacylink.nl` and `privacylink.eu` point to this VPS before enabling those Caddy sites.

## 4. Configure GitHub

In repository settings:

1. Add `staging` and `production` environments, allowing branches for `staging` and restricting `production` to the `main` branch. A production required reviewer is an additional safeguard when the repository plan supports it. Production promotion remains in the existing deployment workflow after staging succeeds.
2. The deployment workflow needs no environment secrets: it publishes the image digest to the public `deploy-staging` or `deploy-production` branch using the workflow `GITHUB_TOKEN` (`contents: write`). The VPS repository stays public so the host can fetch those branches without credentials. Remove the old `VPS_HOST`, `VPS_USER`, `VPS_SSH_PRIVATE_KEY`, and `VPS_SSH_KNOWN_HOSTS` environment secrets once the polling flow is live.
3. Run `PrivacyLink deployment` once with `publish_only=true` to create the GHCR package without attempting a deployment. Then set `ghcr.io/janouwehand/privacylink` to public so the VPS can pull by digest without registry credentials. This makes the container image publicly downloadable; GitHub does not let you change a public package back to private. The source repository is public; make the package-visibility decision deliberately.
4. Add a ruleset for `main` that requires pull requests and both successful status checks: `Backend and frontend tests` and `Build and verify production Linux container`.

The `PrivacyLink deployment` workflow is started manually from a branch. It reruns backend and frontend tests, publishes one image tagged with the Actions run number and attempt (`v<run_number>.<run_attempt>`, for example `v12.1`, `v12.2`, then `v13.1`) and the source commit, then deploys by immutable digest. This gives each build attempt its own increasing version, including workflow reruns. The same version is built into the website footer and the OCI image metadata. After a successful production deployment of a newly built image from `main`, GHCR cleanup retains the newest 20 package versions, and the server deploy command removes unused PrivacyLink images while preserving images still used by staging or production containers. GHCR cleanup is skipped when `image_digest` is supplied for a rollback, so the selected rollback package is not deleted by that run. Keep 20 versions if you want a practical rollback window. On success, the workflow stores the tested digest as a run artifact for 30 days. The optional `image_digest` input redeploys an existing digest to staging for verification; that rollback continues to display the version built into that image. Set `publish_only=true` only for the one-time package setup described above.

## 5. Production data backups

Back up production PostgreSQL and the production blob volume together. Exclude both staging volumes from production backup and restore jobs. Store backups outside the live VPS storage and verify a paired database/blob restore before relying on the service. Configure the backup destination, encryption, schedule, and retention before enabling automated backups; those operational choices are intentionally not guessed here.
