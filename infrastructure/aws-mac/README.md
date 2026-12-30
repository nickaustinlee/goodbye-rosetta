# Disposable Apple Silicon migration lab (default: M1 `mac2`, configurable)

**No rental is necessary to build this project.** The safety stack and the paid rental are separate. Run the local commands below from `infrastructure/aws-mac`. The launcher uses the AWS CLI SSO profile selected in your shell. It never copies local credentials, dotfiles or real app data to the guest. Use an isolated test account where possible.

## Read-only estimate and local checks

```bash
/usr/bin/python3 -B pricing.py
npm ci --ignore-scripts --no-audit --no-fund
npm test
```

Requires AWS CLI v2, Python 3.9+, Node 22 and npm. The estimator makes read-only calls. The test command runs isolated Python tests, CDK synthesis without context lookups, and assertions on the generated template. It does not bootstrap CDK, deploy a stack, allocate hardware or run the remote migration.

**Observed on December 29, 2026** using the selected AWS account. The EC2 price list identifies a billable Dedicated Host by family (for example `mac-m4pro`). The separate `.metal` guest rate is zero. The table shows public On-Demand USD rates before taxes, credits and discounts.

| Host | Model param | Hour | 24h minimum | 24h01 host | Estimated total | N. Virginia used / quota | Oregon used / quota |
|---|---|---:|---:|---:|---:|---:|---:|
| **M1 (default)** | `mac2` | $0.65 | $15.60 | $15.61 | **$16.26** | 0 / 2 | 0 / 0 |
| M2 | `mac2-m2` | $0.878 | $21.07 | $21.09 | $21.72 | 0 / 2 | 0 / 0 |
| M4 | `mac-m4` | $1.23 | $29.52 | $29.54 | $30.19 | 0 / 2 | 0 / 0 |
| M2 Pro | `mac2-m2pro` | $1.56 | $37.44 | $37.47 | $38.11 | 0 / 2 | 0 / 0 |
| M4 Pro | `mac-m4pro` | $1.97 | $47.28 | $47.31 | $47.96 | 0 / 2 | 0 / 0 |

The stack defaults to **`mac2`** (Apple M1, offered in all four `us-east-1a` through `us-east-1d` zones) and accepts `HostModel` values `mac2`, `mac2-m2` (`us-east-1c`/`1d`), `mac-m4`, `mac2-m2pro`, and `mac-m4pro`. The launcher, watchdog, budget filter, and guest runner all inherit the deployed stack's `HostModel` automatically. A quota and a zone listing do not reserve physical hardware. Recheck immediately before booking. Estimates include about $0.53 for a 200 GiB single-zone gp3 disk and $0.12 for [public IPv4](https://aws.amazon.com/vpc/pricing/) over 24 hours. S3, transfer, logs, monitoring, automation and any delayed cleanup are additional. Compare against [AWS Dedicated Host pricing](https://aws.amazon.com/ec2/dedicated-hosts/pricing/) and the [AWS Pricing Calculator](https://calculator.aws/).

## Future deployment only

**The following steps change AWS resources and can incur charges.** Choose one region and keep the same name, account, stack, zone and profile throughout. Do not deploy updates or remove tags during a rental. CDK needs a bootstrapped environment. Review the bootstrap and account permissions separately if the environment is new.

1. Review `cdk.out/MigrationBuddyLab.template.json` and the CDK diff. Select your notification address and zone.
2. Deploy only the safety stack. It creates an isolated VPC and subnet with outbound internet via a public address, no inbound security group rules, no NAT gateway, an instance profile, encrypted private S3 storage, a scheduler, a Lambda watchdog, alarms, SNS and a monthly cost alert scoped to the selected `HostModel` ($20 for `mac2`, $25 for `mac2-m2`, $35 for `mac-m4`, $42 for `mac2-m2pro`, $50 for `mac-m4pro`) in the two quoted regions. The alert can include other rentals of the same model and can lag. It cannot cap charges.
3. Confirm the SNS subscription in your email. Wait for a fresh scheduler heartbeat. Select an Amazon-owned arm64_mac AMI matching your target macOS build. Check [Mac AMI compatibility](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-mac-instances.html) and choose an image with Rosetta support, the SSM agent, AWS CLI v2, Python 3, Command Line Tools and passwordless sudo for ec2-user. SSM needs outbound network access. No inbound SSH key is required.
4. Run the read-only preflight. An absent or stale heartbeat, disabled timer, unconfirmed email, unsuitable image, missing quota or unprotected stack blocks launch.

```bash
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1
export ZONE=us-east-1a
export HOST_MODEL=mac2   # or mac2-m2 (zones 1c/1d), mac-m4, mac2-m2pro, mac-m4pro
# Set ALERT_EMAIL to a real address before the future deployment.
./node_modules/.bin/cdk diff --parameters Zone="$ZONE" --parameters HostModel="$HOST_MODEL" --parameters NotificationEmail="$ALERT_EMAIL"
./node_modules/.bin/cdk deploy --parameters Zone="$ZONE" --parameters HostModel="$HOST_MODEL" --parameters NotificationEmail="$ALERT_EMAIL"
aws ec2 describe-images --owners amazon --filters Name=architecture,Values=arm64_mac \
  --query 'reverse(sort_by(Images,&CreationDate))[:10].[Name,ImageId]' --output table
# Set AMI to the reviewed image ID.
python3 lab.py status
python3 lab.py preflight --ami "$AMI"
```

### Paid launch boundary

Only the separate command below books a host. Supply the verified 12-digit account number in `ACCOUNT`. The guard checks the quoted **24-hour host minimum only** against the limit (e.g. `17` for `mac2`, `22` for `mac2-m2`, `30` for `mac-m4`, `48` for `mac-m4pro`). This is not a spending cap on the resulting bill.

```bash
python3 lab.py rent --account "$ACCOUNT" --ami "$AMI" --max-host-usd 17 --accept-24-hour-charge
```

Allocation begins the rental clock, including boot time. The launcher uses one immutable input object per stack as an allocation lock and uses the stack UUID as a client token and resource tag. It waits for the watchdog to identify the same host before launching a single guest with encrypted 200 GiB gp3, automatic deletion of its disk and interface, and IMDSv2 required. If allocation or guest launch fails, inspect status and the EC2 console. **Never clear the input lock or switch stacks to retry an ambiguous request.** A host without a guest can still cost the full minimum. The watchdog also handles that case.

## Using the rental

| Elapsed time | Work and evidence |
|---|---|
| Before booking | Prepare changes locally, run the offline suite, confirm quota, AMI, permissions, notification address and watchdog. |
| 0–1 h | Confirm SSM Online, run smoke, collect and inspect the first upload. Check OS and architecture. |
| 1–5 h | Run migration. Inspect the genuine x86 app finding, package lists, dry-run invariants, native CLI execution and rollback hashes. |
| 5–12 h | Triage failures, save the first evidence, patch locally and use `--refresh` for regression runs on this same Mac. |
| 12–18 h | Repeat on the now populated native prefix. Optional supervised cases include vendor casks, a custom tap, a running user service, GUI apps and protected Vagrant files. Keep those separate from the automated fixture. |
| 18–19 h | Start the final suite before the 19-hour admission cutoff. Each SSM command has a four-hour execution timeout. |
| 19–23 h | Compare checkpoints, inspect failures and export a local copy. Avoid starting new work. |
| 23h / 23h30 | Alert email, then unconditional guest termination even if a test is still running. |
| 24h01 onward | First eligible release attempt on the next scheduler tick. Repeat each minute until EC2 confirms release. Verify tagged leftovers, collect the final status and close the stack. |

```bash
# Hands-off: wait for SSM Online -> run smoke -> run full 17-stage battery -> collect results
python3 lab.py auto --accept-rosetta-license --collect-dir ../../lab-results/auto-run

# Or run individual suites manually:
python3 lab.py status
python3 lab.py test smoke
# Smoke + recovery and cleanup drills in a private directory, no Rosetta install
python3 lab.py test cleanup --refresh
# After a final smoke PASS, and only with permission to accept Apple's Rosetta license:
python3 lab.py test migration --accept-rosetta-license
# Full expanded 17-stage battery (adds Universal+Intel helper, forced Rosetta, LaunchAgent,
# live P_TRANSLATED parent chain, untapped Cellar dir, --save-script --dry-run, user plugin
# rollback+delete lifecycle, shell conflict preservation, brew services JSON check,
# root-owned /opt/vagrant quarantine/rollback/--sudo-vagrant purge, active 0444 git-pack
# rollback delete, /usr/local/var/mysql + postgresql@18 backup warning & exclusion,
# and guided zero-sudo cleanup --dry-run / quarantine / Finder-reveal / rollback / delete):
python3 lab.py test battery --accept-rosetta-license
# To test a subsequent local patch during the same rental:
python3 lab.py test battery --accept-rosetta-license --refresh
```

These commands queue work. A command ID confirms dispatch only. Check `status` for SSM progress and the latest committed upload. Commands use the originally bundled source unless `--refresh` is specified. Revisions get a content-addressed S3 object and leave the original lock in place. The runner refuses concurrent execution, validates the instance ID and type through IMDSv2, and works as ec2-user. Use Session Manager for supervised diagnostics. Never enter personal credentials on this machine.

```bash
aws ssm start-session --target "$INSTANCE_ID"
aws ssm get-command-invocation --command-id "$COMMAND_ID" --instance-id "$INSTANCE_ID"
```

### Pass criteria

- Smoke runs the isolated application tests and saves a fresh redacted inventory. The automated migration adds a synthetic filesystem recovery drill with a deliberate conflict, retry and repeated restore.
- The `battery` mode runs the full migration suite **plus** 10 additional real-macOS edge-case stages: (1) real Universal `.app` (`lipo -create`) with embedded Intel `LoginItem`, forced-Rosetta `LSArchitecturePriority`, User `LaunchAgent`, and a live running `x86_64` process spawning a Universal child to verify kernel `P_TRANSLATED` + parent tracing; (2) an orphaned untapped `/usr/local/Cellar` directory to verify `homebrew: complete` coverage and manual review surfacing; (3) `--skip-formula` exclusion and live execution of the exported Bash launcher (`--save-script`) in `--dry-run` mode; (4) full `apply` → `rollback list/verify/restore` → `rollback delete` lifecycle on a backdated `~/Library/Frameworks/*.framework`; (5) post-migration `~/.zshrc` edit conflict preservation and purge refusal; (6) `brew services list --json` compatibility; (7) root-owned `/opt/vagrant` + `/usr/local/bin/vagrant` quarantine, rollback, refusal without `--sudo-vagrant`, and deletion with `--sudo-vagrant`; (8) `rollback delete` on restored Homebrew sessions and an active quarantine containing packed read-only `0444` Git objects; (9) `/usr/local/var/mysql` and `/usr/local/var/postgresql@18` backup warning detection and quarantine exclusion; and (10) guided zero-sudo `cleanup` (`--dry-run` invariance, nested archive deduplication, selective quarantine, root-owned Finder-reveal routing, byte-identical rollback, and `rollback delete`).
- The migration installs Rosetta and an Intel Homebrew fixture with jq and tree. It builds and executes an x86_64 app, creates a nested link, a sentinel data file and a simple shell override. It refuses an unfamiliar Intel installation or unrelated automated work. The official Homebrew installer and its dependencies are live downloads on the guest.
- Dry-run fingerprints must match. The first real apply keeps Intel available. Native tools must work directly and in a new zsh login session. The second apply must recognize already installed packages, quarantine Intel and preserve the sentinel.
- The comparison must resolve Intel Homebrew. An incomplete comparison cannot earn a final PASS. Both recovery journals must verify before and after restoring newest first. Selected original directories, links, shell files and sentinel fingerprints must match and Intel jq must run again. Restored Intel fixtures and native packages remain for repeat tests.
- Application regression tests simulate faults such as failed service stops, interrupted deletion and root-owned Vagrant contents. The live automated fixture does not exercise every vendor installer, TCC permission, GUI workflow, actual database or destructive privileged purge. On a failed migration, review the recorded session before retrying. The test workspace is under `/private/tmp/mb.*` on the guest. Use the matching workspace's `quarantine` directory for recovery.

## Getting the results back

```bash
python3 lab.py status
python3 lab.py collect ../../lab-results/first
# After cleanup, choose a different, new directory.
python3 lab.py collect ../../lab-results/final
```

Each completed checkpoint uploads a cumulative Markdown report, test log, available JSON audits, hash snapshots, comparison and captured journals to the private bucket under `results/<UTC timestamp and nonce>/`. A SHA-256 manifest is uploaded last. Collection checks each file and the run ID, writes `watchdog.json` and prints local report paths. The newest directory contains the latest report. The collector returns nonzero on a missing final PASS or checksum mismatch. Earlier evidence remains available after a failed test. If an SSM command failed before its first checkpoint, use its command ID to diagnose it. A previous suite's PASS does not cover an unreported command. Hashes verify transfer consistency, not authenticity against a compromised guest. Treat the logs and manifests as private.

Collection works after termination while the stack exists. Results expire after 14 days. **Destroying the stack deletes the bucket and all versions immediately.** Archive and verify the local results first.

## Safety and final cleanup

The watchdog runs in AWS independently of the guest and SSO. It uses the EC2 allocation timestamp, validates the stack tag, host type, zone and placement, and restricts termination and release permissions by tag. CloudWatch alerts on invocation gaps and exceptions. A successful release API call is provisional until EC2 reports `released`. Tagged volumes, interfaces, snapshots or Elastic IPs cause an alert and require investigation. The watchdog does not indiscriminately delete them.

[EC2 Mac billing](https://aws.amazon.com/ec2/instance-types/mac/) has a 24-hour minimum and per-second billing after that. [Apple Silicon scrubbing](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/mac-instance-stop.html) can take up to 4.5 hours. Metering pauses while the host is pending for scrubbing. A timer is not a guaranteed release deadline. If status is stale, an alarm fires, or an expected release is missing, check the **Dedicated Hosts** page for the recorded ID and region. Verify the tags and occupancy, terminate only the matching guest if needed, and release the correct host when eligible. Confirm the released state independently. Leave the safety stack running until then.

Once status is `complete`, confirm the local archive, manually disable stack termination protection and review `cdk destroy` for this stack. This removes the persistent safety resources and S3 results. The Mac host and instance are deliberately outside CloudFormation. Deleting the stack before release would remove the watchdog while leaving the rental running.
