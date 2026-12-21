import { ConflictException, Injectable, NotFoundException } from "@nestjs/common";
import { InjectModel } from "@nestjs/mongoose";
import { Model } from "mongoose";
import { AuditLogService } from "src/auditlog/auditlog.service";
import { EmailService } from "src/email/email.service";
import { Role, RoleDocument } from "src/role/schema/role.schema";
import { User, UserDocument } from "src/users/users.schema";
import bcrypt from 'bcrypt'
import { createHash, randomBytes, timingSafeEqual } from "crypto";
import { Token, TokenDocument, TokenTypes } from "./schemas/token.schema";
import { RegistationDTO } from "./dtos/regiataion.dto";
import { AuditlogTypes, SubAuditlogTypes } from "src/auditlog/schema/auditlog.schema";
import { EmailVerifyDto } from "./dtos/email-verify.dto";
import { JwtService } from "@nestjs/jwt";

@Injectable()
export class AuthService {
    constructor(
        @InjectModel(User.name)
        private readonly userModel: Model<UserDocument>,

        @InjectModel(Role.name)
        private readonly roleModel: Model<RoleDocument>,

        @InjectModel(Token.name)
        private readonly tokenModel: Model<TokenDocument>,

        private readonly emailService: EmailService,
        private readonly auditlogService: AuditLogService,
        private readonly jwtService: JwtService
    ) { }

    private async hashPassword(password: string): Promise<string> {
        return await bcrypt.hash(password, 14);
    }

    private async verifyPassword(
        login_password: string,
        password: string
    ): Promise<boolean> {
        return await bcrypt.compare(login_password, password);
    }

    private async createToken(email: string): Promise<{
        token: string;
        tokenHash: string;
    }> {
        const token = Buffer.from(JSON.stringify({
            email,
            nonce: randomBytes(64).toString("hex"),
            createdAt: Date.now(),
        })).toString("base64url");

        const tokenHash = createHash("sha256")
            .update(token)
            .digest("hex");

        return {
            token,
            tokenHash
        };
    }

    private async createAccessToken(user: UserDocument): Promise<string> {
        const accessToken = await this.jwtService.signAsync({
            sub: user._id.toString(),
            email: user.email,
            username: user.username,
            roleId: user.roleId.toString(),
        }, {
            expiresIn: '15m',
        });

        return accessToken;
    }

    private async verifyToken(
        token: string,
        storedTokenHash: string
    ): Promise<boolean> {
        if (
            typeof token !== "string" ||
            typeof storedTokenHash !== "string" ||
            !/^[a-f0-9]{64}$/i.test(storedTokenHash)
        ) {
            return false;
        }

        const tokenHash = createHash("sha256")
            .update(token)
            .digest();

        const storedHash = Buffer.from(storedTokenHash, "hex");

        return timingSafeEqual(tokenHash, storedHash);
    }


    async registation(
        dto: RegistationDTO,
        deviceId: string,
        ipAddress: string,
        userAgent: string,
    ) {
        const user = await this.userModel.findOne({ email: dto.email })

        if (user) {
            throw new ConflictException("The User already have an account")
        }

        const userRole = await this.roleModel.findOne({ role: "USER" })

        if (!userRole) {
            throw new NotFoundException("The User Role Cannot be found")
        }

        const hashpass = await this.hashPassword(dto.password)

        const create_user = await this.userModel.create({
            username: dto.username,
            email: dto.email,
            passwordHash: hashpass,
            roleId: userRole._id,
        })

        await this.auditlogService.create(
            create_user.id,
            AuditlogTypes.AUTH,
            SubAuditlogTypes.AUTH_REGISTER,
            {
                ipAddress,
                userAgent: userAgent || undefined,
                description: `Registation Success`,
            }
        );

        const email_verify_token = await this.createToken(create_user.email);

        await this.tokenModel.create({
            user: create_user._id,
            type: TokenTypes.EMAIL_VERIFY,
            tokenHash: email_verify_token.tokenHash,
            expiresAt: new Date(Date.now() + 15 * 60 * 1000),
            isUsed: false,
            ipAddress,
            userAgent,
        });

        await this.emailService.sendVerificationEmail(
            create_user.email,
            create_user.username,
            email_verify_token.token
        );

        return {
            success: true,
            message: "Registation Success, Verification Email Send Success",
        };
    }

    async emailVerification(
        dto: EmailVerifyDto,
        deviceId: string,
        ipAddress: string,
        userAgent: string,
    ) {

    }
}