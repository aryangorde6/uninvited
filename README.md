# Uninvited

**Is fail2ban's 10-minute ban enough?** fail2ban (over 19,000 stars on GitHub) bans an attacker for 10 minutes by default (`bantime = 10m` in its `jail.conf`), and I found no study of whether that keeps attackers away. So every attacker who brute-forces SSH on a fleet of 48 real servers becomes one user in a Flagsmith experiment. A flag decides how long that attacker is banned from the whole fleet (no ban, 10 minutes, or 12 hours), and Flagsmith measures who comes back 12–24 hours later, after every ban has ended.

**Website (live counts, results, method, and the replay): https://uninvited.aryangorde.com**

> **Result (final, all 65 return windows closed Sat 28 Nov, IST):** over 17–25 real attackers per arm, a 10-minute ban did not measurably change how many came back 12–24 hours later: 4 of 25 with no ban, 2 of 17 with 10 minutes, 3 of 23 with 12 hours (10 minutes vs no ban: −4 points, 95% interval −24 to +20). The 12-hour ban can't be called either. Flagsmith's counts equal ours in every arm, and the integrity gate passes. As committed in advance for a tie, the flag then rolled out fail2ban's default (`ban_policy` = 600) to every server.

## For judges

- **The question:** does banning an attacker for fail2ban's default 10 minutes lower the share who come back 12–24 hours later, compared with no ban? The hypothesis was committed at 1:17 PM IST on 26 Nov, before enrolment opened at 2:00 PM ([`PREREGISTRATION.md`](PREREGISTRATION.md), commit `5df9a95`), and the same sentence is in the Flagsmith experiment's hypothesis field.
- **The users are real.** Nobody here is simulated: every identity is an address that tried to log in to one of our servers.
- **Replay it with no key and nothing to install:** the website has no backend. Each page draws itself from one anonymised file, [`site/data/snapshot.json`](site/data/snapshot.json), so the final snapshot is also the replay. To run it on your machine: `python3 -m http.server 8765 --directory site`, then open http://localhost:8765.
- **The integrity gate runs before any result is read.** It prints PASS or FAIL for the sample ratio, unknown arm values, `came_back` in the log against the saved state, every event batch accepted by Flagsmith, and Flagsmith's numbers per arm against ours (details below).
- **Re-run the analysis yourself, also with nothing to install:** `python3 -m uninvited.report --snapshot site/data/snapshot.json --flagsmith site/data/flagsmith.json` (standard library only) reads the same published file, plus the numbers read off Flagsmith's results page, and prints the gate (Flagsmith against ours, per arm) and every result: per arm, per /24 and per network operator, with the intervals. Only the check of the controller's private event log is skipped.
- **Result: can't call it,** in the wording fixed before the start. Over 17 to 25 attackers per arm, a 10-minute ban did not measurably change how many came back 12–24 hours later (difference −4 points, interval −24 to +20). A difference smaller than about 35 points can't be ruled out; detecting a 10-point drop would take about 211 attackers per arm. The 12-hour ban can't be called either (−3 points, −23 to +18). The same holds counted one unit per /24 and per network operator. Details and the full output below ([Result](#result)).
- **Then the winner shipped with the same flag:** no ban length measurably lowered returns, so, as pre-registered for a tie, `ban_policy` was set to 600 (fail2ban's default) for everyone on Sat 28 Nov at 3:02 PM IST, and the next three attackers outside the experiment were each banned on all 48 servers within 0.8 seconds.
- **Video (2:38):** https://youtu.be/xrd4Svr7ex8
- **What a run costs:** **$25.63 of AWS** (the fleet's budget, credits not subtracted, read Sun 29 Nov 3:05 AM IST; paid from AWS credits): 48 `t4g.nano` servers and one `t4g.micro` controller from Thursday noon to Saturday 3:15 PM IST, when every instance was stopped. Their stopped disks (392 GB) add about $1 a day until the instances are deleted. Flagsmith's free plan.

## The experiment

| | |
|---|---|
| Unit | One attacking IPv4 address, known to Flagsmith only as a keyed hash |
| Catch | Five failed SSH logins within ten minutes from one address on one server (fail2ban's defaults) |
| Arms (`ban_policy`, split 34 / 33 / 33) | `control` = `0`, no ban · `ban_10m` = `600`, 10 minutes · `ban_12h` = `43200`, 12 hours; every ban covers all servers, and a later catch bans again for the same length |
| Metric (`came_back`, lower is better) | The address reaches port 22 on any server 12h05m–24h05m after its first catch, after even the longest ban has ended |
| Enrolment | Thu 26 Nov 2:00 PM – Fri 27 Nov 3:00 PM IST (25 hours, at most 5,000 addresses); each address is evaluated once |
| Primary comparison | `ban_10m` against `control`; secondary `ban_12h` against `control` |
| Noise floor | `control` split in two by the identity's last hex digit, an A/A comparison |
| Robustness | The same comparison with one unit per /24 network, and per network operator |
| Stopping | No early stop: no decision before the last window closes |

**The fleet grew during enrolment, and each change is written below the line in the pre-registration with its reason.** It started with 12 servers in four AWS regions, became 24 at 2:08 PM and 48 in 13 regions by 5:14 PM, because far fewer attackers arrived than planned. The arms, the split, the catch rule, the metric, the dates and the analysis did not change.

## Result

**Final: every return window closed by Sat 28 Nov, 2:36 PM IST.** Analysed from the controller's copy taken at 2:41 PM, with Flagsmith's numbers read off its results page after Refresh at about 2:42 PM. Flagsmith's own page stays on "Collecting data", because it names a winner only from 50 identities and 5 conversions in every variation; so the verdict comes from the pre-registered Beta-binomial check on the same counts, which Flagsmith's match exactly.

| Arm (`ban_policy`) | Enrolled | Came back 12–24 h later | Rate | 95% interval |
|---|---|---|---|---|
| No ban (`0`) | 25 | 4 | 16.0% | 6.6–34.9% |
| 10 minutes (`600`) | 17 | 2 | 11.8% | 3.6–34.5% |
| 12 hours (`43200`) | 23 | 3 | 13.0% | 4.7–32.3% |

- **10 minutes vs no ban (primary):** −4.2 points, 95% interval −23.9 to +19.8, chance it is lower 62%: **can't call it.**
- **12 hours vs no ban:** −3.0 points, −22.9 to +17.9, 60%: **can't call it.**
- **Counted one unit per /24 and per network operator:** can't call it either way. 7 of the 9 returns came from one network operator.
- **What the bans did block (mechanical, not the metric):** in the 12 hours after the first catch, the median attacker made 43 login attempts with no ban, 5 with a 10-minute ban and 0 with a 12-hour ban (the firewall dropped the rest). A ban stops an attacker while it lasts; this run found no sign that a longer one keeps it away afterwards, and it could only have seen a large effect.
- **The rollout:** `ban_policy` = 600 for everyone from Sat 28 Nov, 3:02 PM IST (see the Rollout row above).

```
INTEGRITY GATE
  [PASS] sample ratio (34/33/33): {'control': 25, 'ban_10m': 17, 'ban_12h': 23}, p = 0.493
  [PASS] no unknown arm values: 0 attackers with a value outside 0/600/43200
  [PASS] came_back: log matches state: 9 logged, 9 in state
  [PASS] every event batch accepted by Flagsmith: 74 batches, 0 not 2xx
  [PASS] Flagsmith exposures = enrolments (control): Flagsmith 25, controller 25
  [PASS] Flagsmith conversions = came_back (control): Flagsmith 4, controller 4
  [PASS] Flagsmith exposures = enrolments (ban_10m): Flagsmith 17, controller 17
  [PASS] Flagsmith conversions = came_back (ban_10m): Flagsmith 2, controller 2
  [PASS] Flagsmith exposures = enrolments (ban_12h): Flagsmith 23, controller 23
  [PASS] Flagsmith conversions = came_back (ban_12h): Flagsmith 3, controller 3
  [info] A/A noise floor (control, even vs odd identity): 3/13 vs 1/12, p = 0.32

GATE: PASS

RESULTS (only attackers whose window has closed: 65 of 65)

Primary: one unit per address
  control      4 of    25 came back  (16.0%)
  ban_10m      2 of    17 came back  (11.8%)
  ban_12h      3 of    23 came back  (13.0%)
  ban_10m vs control: P(lower) = 61.6%, difference -4.2 points, 95% interval -23.9 to +19.8: can't call it (interval spans zero)
  ban_12h vs control: P(lower) = 60.4%, difference -3.0 points, 95% interval -22.9 to +17.9: can't call it (interval spans zero)
  smallest drop this sample could detect: about 35 points

Robustness: one unit per /24
  control      2 of    20 came back  (10.0%)
  ban_10m      1 of    12 came back  (8.3%)
  ban_12h      0 of    15 came back  (0.0%)
  ban_10m vs control: P(lower) = 49.7%, difference -1.7 points, 95% interval -21.1 to +25.2: can't call it (interval spans zero)
  ban_12h vs control: P(lower) = 82.9%, difference -10.0 points, 95% interval -26.4 to +10.5: can't call it (interval spans zero)
  smallest drop this sample could detect: about 34 points

Robustness: one unit per network operator (ASN)
  control      2 of    15 came back  (13.3%)
  ban_10m      0 of     9 came back  (0.0%)
  ban_12h      0 of     8 came back  (0.0%)
  ban_10m vs control: P(lower) = 78.3%, difference -13.3 points, 95% interval -32.8 to +17.3: can't call it (interval spans zero)
  ban_12h vs control: P(lower) = 75.5%, difference -13.3 points, 95% interval -32.4 to +19.9: can't call it (interval spans zero)
  smallest drop this sample could detect: about 48 points
```

## How Flagsmith is used

Without Flagsmith the servers don't know how long to ban: the flag is the ban policy for the whole fleet.

| Flagsmith part | What it does here |
|---|---|
| Multivariate flag `ban_policy` | Holds the ban length for every server: `0` (no ban), `600` (10 minutes), `43200` (12 hours). Flagsmith assigns each attacker an arm. |
| `get_experiment_flag` | Called once per newly caught attacker, with a keyed hash of its IP as the identity; records the exposure. |
| Event `came_back` | Sent with `track_event` the first time the attacker reaches port 22 again, 12h05m–24h05m after it was first caught. |
| Experiment | `came_back` as the primary metric, lower is better, with the pre-registered hypothesis. Its results page gives the win probability and the credible interval. |
| Flag `ban_enforce` | The kill switch, read every 30 seconds: off means no new enrolments and no new bans on any server. |
| Rollout | On the controller since Fri 27 Nov 3:17 PM IST. Once enrolment has closed, an attacker outside the experiment gets `ban_policy`'s value for everyone, read every 30 seconds along with the kill switch (environment flags, no identity, so no exposure). Attackers in the experiment keep their arm, so the rollout can't touch the measurement. **What happened on Sat 28 Nov:** the experiment was completed at 2:58 PM IST with "Roll out a variant" → `ban_10m`. That set `ban_10m`'s weight to 100%, which is what identities get, but left the flag's control value at `0`, which is what a request with no identity gets, so the controller kept reading `0`. Setting the control value to `600` by hand (3:02:11 PM) fixed it: the controller logged `rollout_policy` 600 at 3:02:46 PM, and the next three catches outside the experiment were banned for 600 seconds on all 48 servers (144 replies, all "ok"). |

## How it works

- **Servers** run stock OpenSSH on port 22 with a password prompt nobody can pass (every password is locked, root login is off). A small firewall table holds bans that expire by themselves and logs packets it drops.
- **One controller** holds every key. It follows each server's SSH log over SSH (a key that can only stream the log) and sends bans back (a key that can only run a ban script that accepts `ban <IPv4> <seconds>`). The servers hold no Flagsmith key.
- **A catch** is five failed logins within ten minutes from one IP on one server, as fail2ban counts them. Log lines are matched with patterns anchored so that an address typed into a username can't get someone else banned.
- **The website** is three static pages (Live, Results, Method) with no framework and no outside requests. `python -m uninvited.export` writes its one data file from the controller's files, and a new snapshot is committed at each check-in; the Pages workflow republishes it. More in [`site/README.md`](site/README.md).

| Where | What |
|---|---|
| `uninvited/sshlog.py` | Turns sshd's log lines into events about addresses |
| `uninvited/rules.py` | The pure decisions: what is a catch, how long an arm bans, the keyed identity, what counts as coming back |
| `uninvited/service.py` | Decides for every event: enrol, ban, or report `came_back` |
| `uninvited/controller.py` | Follows the servers' logs, sends bans, talks to Flagsmith |
| `uninvited/asn.py` | Network operator and country from an offline table, looked up once at enrolment |
| `uninvited/report.py` | The integrity gate and the pre-registered analysis |
| `uninvited/export.py` | The anonymised dataset the website reads |
| `fleet/` | Launcher with hard limits, cloud-init for servers and controller, the ban and log scripts, the firewall table, setup checks, the controller update script |
| `site/` | The website |
| `tests/` | 63 tests, run on every push by `.github/workflows/tests.yml` |

## Data

- **No address is kept.** The controller records each attacker as a keyed hash of its address (HMAC-SHA256, with a key made on the controller that never leaves it), a keyed hash of its /24, and its network operator's number (ASN) and country.
- The website and the export show only those. The export refuses to write anything that looks like an IPv4 address.
- **Usernames that attackers type are never stored or shown,** and sshd never logs passwords.
- Each server's own sshd log is the standard system log, which does name addresses. The controller reads it as a stream and keeps only the hashes; none of it is published.

## Limits

- **Small arms.** Far fewer attackers arrived than planned (about 2–3 catches an hour across 48 servers, against 25 planned), so the arms hold 17 to 25 attackers each and only a large difference could show. The pre-registration gives the smallest detectable drop for each sample size.
- **One unit is one address.** An attacker that comes back from a new address looks like one that stayed away. If bans push attackers to change address more often, bans look better than they are.
- **Attackers are not independent.** Botnets share target lists and networks: 20 of the 65 enrolled came from one network operator. That is why the comparison is rerun with one unit per /24 and per operator.
- **Cloud servers only,** with a password prompt nobody can pass. Attackers may treat home or company servers differently.
- **One day of enrolment and one 12–24-hour window.** Returns after a day are not measured.
- **What a clear answer would take.** Detecting a 10-point drop needs at least about 200 attackers per arm (the pre-registration's table, at a 15% return rate; more if returns are more common, as the result gives for the rate measured here). This fleet drew 65 new attackers in 25 hours of enrolment (2.6 an hour), so three arms of 200 would need about 10 days of enrolment. A rerun should also assign arms by network (one arm per /24 or per operator) rather than by address, so one botnet counts once.
- **Not tested:** escalating bans (fail2ban's `bantime.increment`) and the `recidive` jail, the obvious next arms.
- **Servers that joined later** could catch attackers only from the time they joined. Assignment is random, so this affects every arm alike.

## Setup

**You need:** an AWS account with the AWS CLI (profile `hackathon`, or change `PROFILE` in `fleet/launch.py`) and a cost budget with alerts that does not subtract credits (the launcher refuses to start anything without one); a Flagsmith account (the free Cloud plan works) with its managed warehouse turned on; Python 3.12+ and [uv](https://docs.astral.sh/uv/).

**1. Flagsmith** (one environment):
- multivariate flag `ban_policy`: control value `0`, variations `ban_10m` = `600` and `ban_12h` = `43200`, each with a label;
- flag `ban_enforce`, off;
- metric `came_back`: occurrence, lower is better, event name `came_back`;
- a server-side environment key, saved to a file only you can read.

**2. Your admin key:** `ssh-keygen -t ed25519 -f ~/.ssh/uninvited_admin`, then copy the `.pub` file to `data/pubkeys/admin.pub` (`data/` is git-ignored). Pick an admin port `PORT` (1025–65535); it is opened only to your address.

**3. The controller:**
```bash
uv venv && uv pip install -e . pytest
.venv/bin/python fleet/launch.py check                              # read-only: budget found, what exists
.venv/bin/python fleet/launch.py controller --spend-ok --admin-port PORT
```
Copy this repository to `/opt/uninvited` on the controller and run `sudo sh /opt/uninvited/fleet/controller-setup.sh`. It makes the two limited SSH keys and the hashing key on the controller (no private key leaves it) and prints the two public keys: save them as `data/pubkeys/log.pub` and `data/pubkeys/ban.pub`.

**4. The servers:**
```bash
.venv/bin/python fleet/launch.py servers 12 --spend-ok --admin-port PORT   # spread over the regions in REGIONS (at most 48 servers)
.venv/bin/python fleet/hostkeys.py                                          # host keys from AWS console output
.venv/bin/python fleet/password_check.py HOST                               # each server: expect "PASS: every pair refused"
```
A new AWS account may allow only a few small instances per region until a quota increase; `REGIONS` lists 13 regions so servers can be spread out.

**5. Start the controller:** on the controller, write `/etc/uninvited/controller.env` from `fleet/controller.env.example`, the server list `/etc/uninvited/fleet.json` (`name`, `host`, `port` per server, from `data/fleet.json`), their host keys `/etc/uninvited/ssh/known_hosts` (from `data/known_hosts`) and the Flagsmith key file, then `sudo systemctl enable --now uninvited-controller`. To change its code later, commit and run `UNINVITED_ADMIN_PORT=PORT fleet/update-controller.sh CONTROLLER_HOST` (compares only), then the same with `--go`: it backs up the data, installs the committed code, restarts the service and reports what it logged.

**6. Start the experiment:** create the experiment on `ban_policy` in Flagsmith (rollout 100%, primary metric `came_back`), then turn `ban_enforce` on. Nobody is enrolled outside `UNINVITED_ENROL_FROM`–`UNINVITED_ENROL_UNTIL`.

**What you should see** in `/var/lib/uninvited/events.jsonl`: `controller_start`, one `stream_up` per server, `kill_switch` with `"enforcing": true`, and a `health` line every 5 minutes with events per server. When an attacker is caught inside the window: `enrolled` (hashed identity, arm, hashed /24, ASN, country), `banned`, one `ban_reply` per server, and 12–24 hours later perhaps `came_back`. In Flagsmith, the experiment's exposures rise with each enrolment.

**Check and analyse** (the integrity gate first, then the results):
```bash
cd /opt/uninvited && sudo python3 -m uninvited.report --data /var/lib/uninvited   # on the controller
python3 -m uninvited.report --data DIR --flagsmith flagsmith.json              # with Flagsmith's numbers per arm
python3 -m uninvited.report --snapshot site/data/snapshot.json --flagsmith site/data/flagsmith.json   # from the published dataset
```
The final run's full output is in [Result](#result).

**Update the website's data** (with `--flagsmith flagsmith.json`, the gate's Flagsmith comparison is published too):
```bash
python3 -m uninvited.export --data /var/lib/uninvited --out site/data/snapshot.json
```

**Tests:**
```bash
.venv/bin/python -m pytest
```

**Stop:** `.venv/bin/python fleet/launch.py stop` stops (does not delete) every instance; each one also powers itself off after 4 days.

## Before the hackathon / during the hackathon

- **Before 26 Nov:** the idea and plans, the art and the animated clips (see Credits), and a throwaway test of a free Flagsmith account with made-up identities (kept outside this repository; none of its data is in the experiment).
- **During (from 26 Nov 8:00 AM IST):** all the code in this repository, the website, the servers, and the experiment itself.
- **The demo video** was cut during the hackathon with my own video scripts from an earlier project, adapted for this one (kept outside this repository).

## Credits

- [OpenSSH](https://www.openssh.com/), [nftables](https://netfilter.org/projects/nftables/), the [Flagsmith Python SDK](https://github.com/Flagsmith/flagsmith-python-client).
- Network operator and country at enrolment: [iptoasn.com](https://iptoasn.com/)'s IP-to-ASN table (public domain, PDDL v1.0).
- The website's display type is Ubuntu Sans (Canonical), under the Ubuntu Font Licence ([`site/fonts/LICENCE.txt`](site/fonts/LICENCE.txt)).
- Art: the site's and the video's images were generated with **ChatGPT**, and the short animated clips with Google's **Gemini Omni**, from prompts written for this project.
- Video: narration in synthetic voices from **ElevenLabs**, reading a script written for this project; music "Immersed" by Kevin MacLeod ([incompetech.com](https://incompetech.com)), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); sound effects by DRAGON-STUDIO on Pixabay.

## Licence

MIT. See [LICENSE](LICENSE).

## AI tools used

This project was built with help from AI coding assistants.
