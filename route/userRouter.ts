import { Router, type Request, type Response } from "express";
import { userSigninSchema, userSignupSchema } from "../lib/zod";
import bcrypt from "bcrypt";
import { prisma } from "../prisma/db";
import jwt from "jsonwebtoken";

// Constants and Environment Variables
const saltRounds = 10;
const jsonTok = process.env.JSON_WEB_TOKEN; // Ensure this is properly set in your environment
const JWT_SECRET = process.env.JWT_SECRET || "defaultSecret"; // Avoid hardcoding secrets
const JWT_EXPIRATION = "30d"; // Consider moving this to env variable for flexibility

export const userRouter = Router();

// Signup Route
userRouter.post("/signup", async (req: Request, res: Response) => {
  // Validate Request Body
  const userparse = userSignupSchema.safeParse(req.body);
  if (!userparse.success) {
    return res.status(400).json({
      message: "Invalid input data",
      error: userparse.error,
    });
  }

  try {
    // Encrypt Password
    const encryptedPassword = await bcrypt.hash(
      userparse.data.password,
      saltRounds
    );

    // Create User in Database
    const user = await prisma.user.create({
      data: {
        name: userparse.data.name ?? "",
        username: userparse.data.username ?? "",
        password: encryptedPassword,
        email: userparse.data.email,
      },
    });

    // Generate JWT Token
    const jsonToken = jwt.sign({ userId: user.user_id }, JWT_SECRET, {
      expiresIn: JWT_EXPIRATION,
    });

    // Set Cookie and Send Response
    return res
      .status(200)
      .cookie("token", jsonToken, {
        httpOnly: true, // Frontend cannot read it
        secure: process.env.NODE_ENV === "production", // Secure cookies in production
        sameSite: "strict", // Protection from CSRF
        maxAge: 24 * 60 * 60 * 1000, // 1 day
      })
      .json({
        message: `${user.name} has been registered successfully.`,
      });
  } catch (error) {
    console.error("Error during signup:", error);
    return res.status(500).json({
      message: "Internal server error. Please try again later.",
      error: error,
    });
  }
});

userRouter.post("/signin", async (req: Request, res: Response) => {
  const userparse = userSigninSchema.safeParse(req.body);
  if (!userparse.success) {
    return res.status(400).json({
      message: "Invalid input data",
      error: userparse.error,
    });
  }

  try {
    const user = await prisma.user.findFirst({
      where: {
        username: userparse.data.username,
      },
    });

    if (!user) {
      return res.status(404).json({
        msg: "user not found",
      });
    }
    const passwordValidation = bcrypt.compare(
      userparse.data.password,
      user.password
    );
    if (!passwordValidation) {
      return res.status(404).json({
        msg: "incorrect password",
      });
    }
    const jsonToken = jwt.sign({ userId: user.user_id }, JWT_SECRET, {
      expiresIn: JWT_EXPIRATION,
    });

    // Set Cookie and Send Response
    return res
      .status(200)
      .cookie("token", jsonToken, {
        httpOnly: true, // Frontend cannot read it
        secure: process.env.NODE_ENV === "production", // Secure cookies in production
        sameSite: "strict", // Protection from CSRF
        maxAge: 24 * 60 * 60 * 1000, // 1 day
      })
      .json({
        message: `${user.name} has been registered successfully.`,
      });
  } catch (error) {
    console.error("Error during signup:", error);
    return res.status(500).json({
      message: "Internal server error. Please try again later.",
      error: error,
    });
  }
});



