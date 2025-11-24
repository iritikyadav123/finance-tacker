import { Router, type Request, type Response } from "express";
import { userRouter } from "./userRouter";
import { prisma } from "../prisma/db";
export const router = Router();

router.use(userRouter)

router.get('/testServer', (req: Request,res: Response) => {
    const user = prisma.user.count();
    res.json({
        msg : user
    })
})