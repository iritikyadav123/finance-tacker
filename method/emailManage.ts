import nodemailer from "nodemailer";
import type { Transporter, SendMailOptions } from "nodemailer";

// Interface for email configuration
interface EmailConfig {
  service: string;
  user: string;
  password: string;
  from?: string;
}

// Interface for email options
interface EmailOptions {
  to: string | string[];
  subject: string;
  text?: string;
  html?: string;
  cc?: string | string[];
  bcc?: string | string[];
  attachments?: Array<{
    filename: string;
    path?: string;
    content?: string | Buffer;
  }>;
}

// Interface for email result
interface EmailResult {
  success: boolean;
  messageId?: string;
  error?: string;
}

// Email Configuration Class
class EmailConfiguration {
  constructor(
    public readonly service: string = "gmail",
    public readonly user: string = process.env.EMAIL ||
      "",
    public readonly password: string = process.env.EMAIL_PASSWORD ||
      "",
    public readonly from: string = process.env.EMAIL ||
      ""
  ) {
    this.validate();
  }

  private validate(): void {
    if (!this.user || !this.password) {
      throw new Error(
        "Email credentials are required. Please set EMAIL and EMAIL_PASSWORD environment variables."
      );
    }
  }

  getConfig(): EmailConfig {
    return {
      service: this.service,
      user: this.user,
      password: this.password,
      from: this.from,
    };
  }
}

// Email Template Class
class EmailTemplate {
  constructor(
    private subject: string,
    private textTemplate: string,
    private htmlTemplate?: string
  ) {}

  // Replace placeholders in templates
  private replacePlaceholders(
    template: string,
    data: Record<string, string>
  ): string {
    let result = template;
    for (const [key, value] of Object.entries(data)) {
      const regex = new RegExp(`{{${key}}}`, "g");
      result = result.replace(regex, value);
    }
    return result;
  }

  // Generate email content from template
  generateContent(data: Record<string, string>): {
    subject: string;
    text: string;
    html?: string;
  } {
    return {
      subject: this.replacePlaceholders(this.subject, data),
      text: this.replacePlaceholders(this.textTemplate, data),
      html: this.htmlTemplate
        ? this.replacePlaceholders(this.htmlTemplate, data)
        : undefined,
    };
  }
}

// Email Class - represents a single email
class Email {
  private options: EmailOptions;
  private sent: boolean = false;
  private sentAt?: Date;
  private messageId?: string;

  constructor(options: EmailOptions) {
    this.options = options;
    this.validate();
  }

  private validate(): void {
    if (!this.options.to) {
      throw new Error("Recipient email address is required.");
    }
    if (!this.options.subject) {
      throw new Error("Email subject is required.");
    }
    if (!this.options.text && !this.options.html) {
      throw new Error("Email must have either text or HTML content.");
    }
  }

  getOptions(): EmailOptions {
    return { ...this.options };
  }

  markAsSent(messageId: string): void {
    this.sent = true;
    this.sentAt = new Date();
    this.messageId = messageId;
  }

  isSent(): boolean {
    return this.sent;
  }

  getSentAt(): Date | undefined {
    return this.sentAt;
  }

  getMessageId(): string | undefined {
    return this.messageId;
  }
}

// Email Service Class - manages email sending
class EmailService {
  private transporter: Transporter;
  private config: EmailConfiguration;
  private emailHistory: Email[] = [];

  constructor(config?: Partial<EmailConfig>) {
    this.config = new EmailConfiguration(
      config?.service,
      config?.user,
      config?.password,
      config?.from
    );

    this.transporter = nodemailer.createTransport({
      service: this.config.service,
      auth: {
        user: this.config.user,
        pass: this.config.password,
      },
    });
  }

  // Send a single email
  async sendEmail(options: EmailOptions): Promise<EmailResult> {
    try {
      const email = new Email(options);

      const mailOptions: SendMailOptions = {
        from: this.config.from,
        to: options.to,
        subject: options.subject,
        text: options.text,
        html: options.html,
        cc: options.cc,
        bcc: options.bcc,
        attachments: options.attachments,
      };

      const info = await this.transporter.sendMail(mailOptions);

      email.markAsSent(info.messageId);
      this.emailHistory.push(email);

      console.log("✅ Email sent successfully: %s", info.messageId);

      return {
        success: true,
        messageId: info.messageId,
      };
    } catch (error) {
      console.error("❌ Error sending email:", error);
      return {
        success: false,
        error: error instanceof Error ? error.message : "Unknown error",
      };
    }
  }

  // Send email using template
  async sendTemplateEmail(
    to: string | string[],
    template: EmailTemplate,
    data: Record<string, string>
  ): Promise<EmailResult> {
    const content = template.generateContent(data);
    return this.sendEmail({
      to,
      subject: content.subject,
      text: content.text,
      html: content.html,
    });
  }

  // Send OTP email
  async sendOTPEmail(
    to: string,
    otp: string,
    username: string
  ): Promise<EmailResult> {
    const otpTemplate = new EmailTemplate(
      "Your OTP Code",
      `Hi {{username}},

Your OTP code is: {{otp}}

This code will expire in 5 minutes. Please do not share this code with anyone.

If you didn't request this code, please ignore this email.

Best regards,
Your App Team`,
      `
<!DOCTYPE html>
<html>
<head>
  <style>
    body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
    .container { max-width: 600px; margin: 0 auto; padding: 20px; }
    .otp-box { background-color: #f4f4f4; border: 2px dashed #007bff; border-radius: 8px; padding: 20px; text-align: center; margin: 20px 0; }
    .otp-code { font-size: 32px; font-weight: bold; color: #007bff; letter-spacing: 5px; }
    .warning { color: #dc3545; font-size: 14px; margin-top: 20px; }
    .footer { margin-top: 30px; font-size: 12px; color: #666; }
  </style>
</head>
<body>
  <div class="container">
    <h2>Hi {{username}},</h2>
    <p>Your OTP code is:</p>
    <div class="otp-box">
      <div class="otp-code">{{otp}}</div>
    </div>
    <p>This code will expire in <strong>5 minutes</strong>.</p>
    <p class="warning">⚠️ Please do not share this code with anyone.</p>
    <p>If you didn't request this code, please ignore this email.</p>
    <div class="footer">
      <p>Best regards,<br>Your App Team</p>
    </div>
  </div>
</body>
</html>
      `
    );

    return this.sendTemplateEmail(to, otpTemplate, { username, otp });
  }

  // Send welcome email
  async sendWelcomeEmail(to: string, username: string): Promise<EmailResult> {
    return this.sendEmail({
      to,
      subject: "Welcome to Your Finance Tracker App!",
      text: `Hi ${username},\n\nWelcome to your Finance Tracker App! We are excited to help you take control of your finances by tracking your expenditures and setting monthly budget goals. We’re here to make sure you can manage your finances with ease and confidence.\n\nBest regards,\nYour Finance Tracker Team`,
      html: `
        <h2>Hi ${username},</h2>
        <p>Welcome to your <strong>Finance Tracker App</strong>! We are excited to help you take control of your finances by tracking your expenditures and setting monthly budget goals. With our platform, you can stay on top of your spending and plan ahead for the month.</p>
        <p>Best regards,<br>Your Finance Tracker Team</p>
      `,
    });
  }

  // Send password reset email
  async sendPasswordResetEmail(
    to: string,
    resetLink: string,
    username: string
  ): Promise<EmailResult> {
    return this.sendEmail({
      to,
      subject: "Password Reset Request",
      text: `Hi ${username},\n\nClick the link below to reset your password:\n${resetLink}\n\nThis link will expire in 1 hour.\n\nBest regards,\nYour App Team`,
      html: `
        <h2>Hi ${username},</h2>
        <p>Click the button below to reset your password:</p>
        <a href="${resetLink}" style="display: inline-block; padding: 10px 20px; background-color: #007bff; color: white; text-decoration: none; border-radius: 5px;">Reset Password</a>
        <p>This link will expire in 1 hour.</p>
        <p>If you didn't request this, please ignore this email.</p>
        <p>Best regards,<br>Your App Team</p>
      `,
    });
  }

  // Verify transporter connection
  async verifyConnection(): Promise<boolean> {
    try {
      await this.transporter.verify();
      console.log("✅ Email service is ready to send emails");
      return true;
    } catch (error) {
      console.error("❌ Email service connection failed:", error);
      return false;
    }
  }

  // Get email history
  getEmailHistory(): Email[] {
    return [...this.emailHistory];
  }

  // Get sent email count
  getSentEmailCount(): number {
    return this.emailHistory.filter((email) => email.isSent()).length;
  }

  // Clear email history
  clearHistory(): void {
    this.emailHistory = [];
  }
}

// Example Usage
const emailService = new EmailService({
  service: "gmail",
  user: process.env.EMAIL,
  password: process.env.EMAIL_PASSWORD,
});

// Verify connection
// emailService.verifyConnection().then(async (isConnected) => {
//   if (isConnected) {
//     // Send OTP email
//     const result = await emailService.sendOTPEmail(
//       "iritikyadav123@gmail.com",
//       "123456",
//       "ritik yadav"
//     );
//     console.log("OTP Email Result:", result);

//     // Send welcome email
//     const welcomeResult = await emailService.sendWelcomeEmail(
//       "iritikyadav123@gmail.com",
//       "John Doe"
//     );
//     console.log("Welcome Email Result:", welcomeResult);

//     // Get statistics
//     console.log("Total emails sent:", emailService.getSentEmailCount());
//   }
// });

export {
  emailService,
  EmailTemplate,
  Email,
  EmailConfiguration,
  //   EmailOptions,
  //   EmailResult,
};
