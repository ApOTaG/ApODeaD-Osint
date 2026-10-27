// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { defineConfig } from "drizzle-kit";

// Used only by `npm run db:generate`. At runtime the app creates its tables itself (src/server/db/migrate.ts).
export default defineConfig({
  dialect: "sqlite",
  schema: "./src/server/db/schema.ts",
  out: "./drizzle",
  dbCredentials: { url: process.env.DATABASE_PATH ?? "./data/apodead.db" },
});
