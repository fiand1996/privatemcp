import { z } from "zod";

const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{1,31}$/;

export const setupAdminSchema = z.object({
  username: z
    .string()
    .trim()
    .toLowerCase()
    .min(2, "Username must be at least 2 characters")
    .max(32, "Username must be at most 32 characters")
    .regex(
      USERNAME_RE,
      "Username must start with a letter/digit and contain only a-z, 0-9, ., _, -",
    ),
  name: z.string().trim().min(1, "Display name is required").max(100),
  email: z
    .string()
    .trim()
    .toLowerCase()
    .email("Invalid email address")
    .optional()
    .or(z.literal("")),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .max(128, "Password is too long"),
});

export const passwordLoginSchema = z.object({
  identifier: z
    .string()
    .trim()
    .min(1, "Username or email is required")
    .max(128),
  password: z.string().min(1, "Password is required").max(128),
});

export const changePasswordSchema = z.object({
  username: z
    .string()
    .trim()
    .toLowerCase()
    .min(2)
    .max(32)
    .regex(
      USERNAME_RE,
      "Username must start with a letter/digit and contain only a-z, 0-9, ., _, -",
    )
    .optional()
    .or(z.literal("")),
  currentPassword: z.string().max(128).optional(),
  newPassword: z
    .string()
    .min(8, "New password must be at least 8 characters")
    .max(128, "Password is too long"),
});

export type SetupAdminInput = z.infer<typeof setupAdminSchema>;
export type PasswordLoginInput = z.infer<typeof passwordLoginSchema>;
export type ChangePasswordInput = z.infer<typeof changePasswordSchema>;
