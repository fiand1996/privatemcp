import { sqliteTable, text, integer } from "drizzle-orm/sqlite-core";
import { USER_ROLES, UserRole } from "@repo/contracts";

export const users = sqliteTable("users", {
  id: text("id").primaryKey(),
  sub: text("sub").notNull().unique(),
  username: text("username").unique(),
  email: text("email"),
  passwordHash: text("password_hash"),
  name: text("name").notNull(),
  picture: text("picture"),
  role: text("role", { enum: USER_ROLES }).notNull().default(UserRole.ADMIN),
  provider: text("provider").notNull().default("local"),
  tokenVersion: integer("token_version").notNull().default(0),
  createdAt: integer("created_at").notNull(),
  lastLoginAt: integer("last_login_at").notNull(),
});
