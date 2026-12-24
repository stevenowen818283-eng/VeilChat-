# VeilChat — Private End-to-End Encrypted Messaging

VeilChat is a private messaging platform with **genuine client-side E2EE**.
Create unlimited encrypted rooms, invite anyone with a single link (guests
don't need an account), share text, images, video, voice notes and files —
all encrypted in the browser before they hit the server.

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Configure environment
cp .env.example .env
# edit .env — set DATABASE_URL, JWT_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD

# 3. Create the database (PostgreSQL 14+)
createdb veilchat

# 4. Run migrations
npm run migrate

# 5. Start the server
npm start
