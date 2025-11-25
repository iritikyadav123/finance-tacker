import { z } from "zod";

const noSequential = (password: string) => {
  const seq = ["0123","1234","2345","3456","4567","5678","6789",
               "abcd","bcde","cdef","defg","efgh","fghi","ghij",
               "ABCD","BCDE","CDEF","DEFG","EFGH","FGHI","GHIJ"];

  for (let pattern of seq) {
    if (password.includes(pattern)) return false;
  }
  return true;
};

export const userSignupSchema = z.object({
  name: z.string().min(3).max(50).optional(),
  email: z.string().min(5).max(150),
  username: z.string().min(5).max(80).optional(),
  password: z
    .string()
    .min(8, { message: "Password must be at least 8 characters long" })
    .max(40, { message: "Password must be less than 40 characters" })
    .regex(/[A-Z]/, { message: "Password must contain at least one uppercase letter" })
    .regex(/[\W_]/, { message: "Password must contain at least one special character" })
    .refine(noSequential, {
      message: "Password must not contain sequential characters like 1234 or abcd",
    }),
});

export const userSigninSchema = z.object({
    username: z.string().min(5).max(80),
    password: z
    .string()
    .min(8, { message: "Password must be at least 8 characters long" })
    .max(40, { message: "Password must be less than 40 characters" })
    .regex(/[A-Z]/, { message: "Password must contain at least one uppercase letter" })
    .regex(/[\W_]/, { message: "Password must contain at least one special character" })
    .refine(noSequential, {
      message: "Password must not contain sequential characters like 1234 or abcd",
    }),
})

export const emailStructureValidation = z.object({
    email: z.string().min(5).max(150)
})

export const usernameStructureValidation = z.object({
    username: z.string().min(5).max(80)
})
