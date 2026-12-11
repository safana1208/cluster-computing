# Running the project on three PCs over Tailscale

| Person | Node   | Runs                         | Listens on (Tailscale only) |
|--------|--------|------------------------------|-----------------------------|
| Safana | AST    | `deploy/ast-node.yml`        | `AST_IP:8000`               |
| Daniel | AI     | `deploy/ai-node.yml`         | `AI_IP:8100`                |
| Khairy | Master | `deploy/master-node.yml`     | `MASTER_IP:8501` (events); 8080/8501 on 127.0.0.1 |

Calls: Master → AI (8100) → AST (8000); the security dashboard also calls AST (8000);
AI and AST send events to the dashboard (8501).

1. `git pull`, then copy `deploy/.env` from Daniel (same file on all three PCs, never commit it).
2. Start in order: **AST → AI → Master**:
   `docker compose -f deploy/<ast|ai|master>-node.yml up -d --build`
3. Khairy opens http://127.0.0.1:8080 (Master) and http://127.0.0.1:8501 (security dashboard).

If Docker refuses to bind to the Tailscale IP (seen on some Windows/macOS setups), add
`AST_BIND=0.0.0.0` / `AI_BIND=0.0.0.0` / `MASTER_BIND=0.0.0.0` to `deploy/.env`; the Tailscale
access policy still decides who can connect, but then also check the OS firewall for the LAN.
