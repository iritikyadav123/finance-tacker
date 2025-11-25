import crypto from "crypto";

// Interface for OTP details
interface OTPDetails {
  otp: string;
  timestamp: number;
  expiresAt: number;
}

// Interface for validation result
interface ValidationResult {
  valid: boolean;
  message: string;
}

// OTP Configuration class
class OTPConfig {
  constructor(
    public readonly expiryMinutes: number = 5,
    public readonly otpLength: number = 6,
    public readonly maxAttempts: number = 3,
    public readonly secretKey: string = process.env.OTP_SECRET ||
      "default-secret-key"
  ) {}
}

// OTP class - represents a single OTP
class OTP {
  private readonly otp: string;
  private readonly timestamp: number;
  private readonly expiresAt: number;
  private readonly username: string;
  private readonly email: string;
  private attempts: number = 0;
  private isUsed: boolean = false;

  constructor(
    username: string,
    email: string,
    config: OTPConfig,
    timestamp?: number
  ) {
    this.username = username;
    this.email = email;
    this.timestamp = timestamp || Date.now();
    this.expiresAt = this.timestamp + config.expiryMinutes * 60 * 1000;
    this.otp = this.generate(config);
  }

  // Generate the OTP
  private generate(config: OTPConfig): string {
    const otpString = `${this.username}${this.email}${this.timestamp}${config.secretKey}`;
    const hash = crypto.createHash("sha256").update(otpString).digest("hex");
    const numericHash = parseInt(hash, 16);
    return (numericHash % Math.pow(10, config.otpLength))
      .toString()
      .padStart(config.otpLength, "0");
  }

  // Get OTP value
  getOTP(): string {
    return this.otp;
  }

  // Get timestamp
  getTimestamp(): number {
    return this.timestamp;
  }

  // Get expiry time
  getExpiresAt(): number {
    return this.expiresAt;
  }

  // Check if OTP is expired
  isExpired(): boolean {
    return Date.now() > this.expiresAt;
  }

  // Check if OTP has been used
  hasBeenUsed(): boolean {
    return this.isUsed;
  }

  // Mark OTP as used
  markAsUsed(): void {
    this.isUsed = true;
  }

  // Increment attempt counter
  incrementAttempts(): number {
    return ++this.attempts;
  }

  // Get current attempt count
  getAttempts(): number {
    return this.attempts;
  }

  // Verify the entered OTP
  verify(enteredOTP: string, config: OTPConfig): ValidationResult {
    // Check if already used
    if (this.isUsed) {
      return { valid: false, message: "OTP has already been used." };
    }

    // Check if expired
    if (this.isExpired()) {
      return { valid: false, message: "OTP has expired." };
    }

    // Check attempt limit
    if (this.attempts >= config.maxAttempts) {
      return { valid: false, message: "Maximum attempts exceeded." };
    }

    // Increment attempts
    this.incrementAttempts();

    // Validate format
    if (!/^\d+$/.test(enteredOTP) || enteredOTP.length !== config.otpLength) {
      return { valid: false, message: "Invalid OTP format." };
    }

    // Compare OTPs using timing-safe comparison
    try {
      const isValid = crypto.timingSafeEqual(
        Buffer.from(this.otp),
        Buffer.from(enteredOTP)
      );

      if (isValid) {
        this.markAsUsed();
        return { valid: true, message: "OTP validated successfully." };
      } else {
        return {
          valid: false,
          message: `Invalid OTP. ${
            config.maxAttempts - this.attempts
          } attempts remaining.`,
        };
      }
    } catch (error) {
      return { valid: false, message: "Invalid OTP." };
    }
  }

  // Get OTP details
  getDetails(): OTPDetails {
    return {
      otp: this.otp,
      timestamp: this.timestamp,
      expiresAt: this.expiresAt,
    };
  }
}

// OTP Manager class - manages multiple OTPs
class OTPManager {
  private otps: Map<string, OTP> = new Map();
  private config: OTPConfig;

  constructor(config?: Partial<OTPConfig>) {
    this.config = new OTPConfig(
      config?.expiryMinutes,
      config?.otpLength,
      config?.maxAttempts,
      config?.secretKey
    );
  }

  // Generate a unique key for storing OTP
  private generateKey(username: string, email: string): string {
    return `${username}:${email}`;
  }

  // Create and store a new OTP
  createOTP(username: string, email: string): OTPDetails {
    const key = this.generateKey(username, email);

    // Remove old OTP if exists
    if (this.otps.has(key)) {
      this.otps.delete(key);
    }

    // Create new OTP
    const otp = new OTP(username, email, this.config);
    this.otps.set(key, otp);

    return otp.getDetails();
  }

  // Validate OTP
  validateOTP(
    username: string,
    email: string,
    enteredOTP: string
  ): ValidationResult {
    const key = this.generateKey(username, email);
    const otp = this.otps.get(key);

    if (!otp) {
      return { valid: false, message: "No OTP found for this user." };
    }

    const result = otp.verify(enteredOTP, this.config);

    // Clean up if OTP is used or max attempts reached
    if (result.valid || otp.getAttempts() >= this.config.maxAttempts) {
      this.otps.delete(key);
    }

    return result;
  }

  // Get OTP object (for testing/debugging)
  getOTP(username: string, email: string): OTP | undefined {
    const key = this.generateKey(username, email);
    return this.otps.get(key);
  }

  // Clear expired OTPs
  clearExpiredOTPs(): number {
    let clearedCount = 0;
    for (const [key, otp] of this.otps.entries()) {
      if (otp.isExpired()) {
        this.otps.delete(key);
        clearedCount++;
      }
    }
    return clearedCount;
  }

  // Get total active OTPs
  getActiveOTPCount(): number {
    return this.otps.size;
  }

  // Clear all OTPs
  clearAllOTPs(): void {
    this.otps.clear();
  }
}

// Example Usage
const otpManager = new OTPManager({
  expiryMinutes: 5,
  otpLength: 6,
  maxAttempts: 3,
  secretKey: process.env.OTP_SECRET_KEY,
});

// // Generate OTP
// const otpDetails = otpManager.createOTP("john_doe", "john@example.com");
// console.log("Generated OTP:", otpDetails.otp);
// console.log("Expires at:", new Date(otpDetails.expiresAt));

// // Validate OTP - Wrong OTP
// const result1 = otpManager.validateOTP(
//   "john_doe",
//   "john@example.com",
//   "123456"
// );
// console.log("Validation Result 1:", result1);

// // Validate OTP - Correct OTP
// const result2 = otpManager.validateOTP(
//   "john_doe",
//   "john@example.com",
//   otpDetails.otp
// );
// console.log("Validation Result 2:", result2);

// // Try to use same OTP again
// const result3 = otpManager.validateOTP(
//   "john_doe",
//   "john@example.com",
//   otpDetails.otp
// );
// console.log("Validation Result 3:", result3);

export { OTP, OTPManager, OTPConfig,otpManager};
