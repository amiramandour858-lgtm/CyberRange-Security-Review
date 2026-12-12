# Microsoft Threat Modeling Tool: elements to draw (CyberRange, Level 1 DFD)

Open the SDL "Generic" template. Draw these elements and flows exactly as in `dfd-level1.png` (IDs match the picture).
Property names come from the standard SDL template and can differ a little by tool version. Set what you see.

## Trust boundaries (Generic Trust Line/Border Boundary)
- TB1 Internet / user browsers (untrusted)
- TB2 Flask app process (app.py, 127.0.0.1:5001)
- TB3 Host storage (local disk)
- TB4 Source control / CI

## External entities
| ID | Name | Notes |
|---|---|---|
| EE1 | Player | role=player, registered via /register |
| EE2 | Anonymous visitor / attacker | can reach /register and /login only |
| EE3 | Challenge author | role=author, uses /manage* |
| EE4 | Administrator | role=admin, uses /manage* |
| EE5 | GitHub repo + Actions runner | runs pytest on push and pull_request |
| EE6 | Team developers | push branches, open PRs |

## Processes (all inside TB2, Python/Flask, single process)
| ID | Name | Routes | Properties to set |
|---|---|---|---|
| P1 | Authentication and session | /register /login /logout /profile | Accepts input from multiple users: Yes. Implements authentication: Yes (password hash, Werkzeug). Code type: Managed (Python). Running as: local user. |
| P2 | Browse and search | /dashboard /competition/<id> /challenge/<id> /search /leaderboard/<id> | Multiple users: Yes. Authentication: session cookie. Input: query string q. |
| P3 | Flag submission and scoring | /submit/<id> | Multiple users: Yes. Updates scores (integrity sensitive). |
| P4 | Team management | /team/<id> /team/join | Multiple users: Yes. Uses invite code as secret. |
| P5 | Challenge management | /manage /manage/new /manage/announcement | Role checked from DB (admin, author). Accepts file upload. |
| P6 | JSON API | /api/me /api/challenge/<id> /api/team/<id>/activity | Returns JSON, same session cookie. |
| P7 | File delivery | /challenge-file/<path> | Reads files from disk by user-supplied path. |

## Data stores
| ID | Name | Location | Properties to set |
|---|---|---|---|
| DS1 | SQLite database | TB3, instance/cyberrange.sqlite | Stores credentials: Yes (password hashes). Stores sensitive data: Yes (flag hashes, invite codes, submitted flags in plaintext). Encrypted: No. Backup: No. |
| DS2 | Upload folder | TB3, instance/uploads | Stores challenge files. Write access: author/admin through P5. Encrypted: No. |
| DS3 | Session cookie | TB1, in the browser | Signed (Flask itsdangerous), not encrypted. Holds user_id and role. |

## Data flows (set Transport protocol: HTTP, Encrypted: No, because the app is localhost only)
| ID | From > To | Data | Sensitive flags |
|---|---|---|---|
| F1 | EE2 > P1 | username, email, password | Transmits credentials: Yes |
| F2 | EE1 > P1 | login, profile update (email, role) | Transmits credentials: Yes |
| F3 | P1 > DS3 | Set-Cookie (user_id, role) | Session token |
| F4 | DS3 > P2 (and all processes) | cookie on every request | Session token |
| F5 | P1 <> DS1 | users rows | Credentials |
| F6 | EE1 > P2 | page requests, search q | |
| F7 | P2 <> DS1 | challenges, announcements, scores | |
| F8 | EE1 > P3 | flag guess | Secret-like |
| F9 | P3 <> DS1 | submissions, solves, flag_hash | Integrity critical |
| F10 | EE1 > P4 | team id, invite code | Secret-like |
| F11 | P4 <> DS1 | teams, members | |
| F12 | EE3 > P5 | challenge, flag, file, announcement | |
| F13 | EE4 > P5 | management actions | |
| F14 | P5 > DS1 | challenges, announcements | |
| F15 | P5 > DS2 | uploaded file (original filename) | |
| F16 | EE1 > P6 | API requests | |
| F17 | P6 <> DS1 | users, challenges, submissions | |
| F18 | EE1 > P7 | filename | |
| F19 | DS2 > P7 | file bytes | |
| F20 | P7 > EE1 | file download | |
| F21 | EE6 > EE5 | push, PR | |
| F22 | EE5 > EE6 | CI result | |

## After "Generate threats" (what the brief asks for)
1. Export the threat list. For every threat, mark it Applicable or Not applicable.
2. For Not applicable, write the reason in the Justification box. Likely rejects, with reasons:
   - Anything about "cross-domain / external web service / WCF / Azure": the app is one Flask process, no such components.
   - Anything about data store "Log data" or backup restore: the app has no log store.
   - Repudiation on EE5/EE6 as an app threat: out of scope, handled by Git history. (Judgment call. Keep it if you want a CI threat.)
3. Add the missing threats TMT will not generate (see `threat-model.md`, rows marked "Added by team"): business logic (duplicate scoring), path traversal, upload content, IDOR on /api, flag hash exposure, unpublished content leak.
