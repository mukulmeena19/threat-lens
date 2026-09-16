# Dashboard setup

```powershell
cd frontend
npm install
npm run dev
```

The Vite development server proxies `/api` and `/health` to `127.0.0.1:8000`. Upload a
classic PCAP through the dashboard or enable the explicitly labelled demo-data mode.
Demo values are isolated in the frontend and never mixed into real analysis responses.
For a production-like local stack, run `docker compose up --build` and open
`http://localhost:8080`.
