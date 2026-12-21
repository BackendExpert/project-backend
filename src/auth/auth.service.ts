import { ConflictException, Injectable, NotFoundException } from "@nestjs/common";
import { InjectModel } from "@nestjs/mongoose";
import { Model } from "mongoose";
import { AuditLogService } from "src/auditlog/auditlog.service";
import { EmailService } from "src/email/email.service";
import { Role, RoleDocument } from "src/role/schema/role.schema";
import { User, UserDocument } from "src/users/users.schema";
import bcrypt from 'bcrypt'
import { createHash, randomBytes, timingSafeEqual } from "crypto";
import { Token, TokenDocument } from "./schemas/token.schema";
import { RegistationDTO } from "./dtos/regiataion.dto";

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
        private readonly auditlogService: AuditLogService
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

    private async createToken(): Promise<{
        token: string;
        tokenHash: string;
    }> {
        const token = randomBytes(64).toString("hex");

        const tokenHash = createHash("sha256")
            .update(token)
            .digest("hex");

        return {
            token,
            tokenHash
        };
    }

    private async verifyToken(
        token: string,
        storedTokenHash: string
    ): Promise<boolean> {
        if (
            typeof token !== "string" ||
            typeof storedTokenHash !== "string" ||
            !/^[a-f0-9]{128}$/i.test(token) ||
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


    async registation (
        dto: RegistationDTO,
        deviceId: string,
        ipAddress: string,
        userAgent: string,
    ) {
        const user = await this.userModel.findOne({ email: dto.email })

        if(user) {
            throw new ConflictException("The User already have an account")
        }

        const hashpass = await this.hashPassword(dto.password)

        const userRole = await this.roleModel.findOne({ role: "USER" })

        if(!userRole) {
            throw new NotFoundException("The User Role Cannot be found")
        }

        const create_user = await this.userModel.create({
            
        })



    }
}