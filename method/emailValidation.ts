import validator from 'validator';
import dns from 'dns';
import { promisify } from 'util';

// Promisify DNS functions
const resolveMx = promisify(dns.resolveMx);

// Validation result interfaces
interface ValidationResult {
    isValid: boolean;
    errors: string[];
    warnings: string[];
    details: {
        format?: boolean;
        domain?: boolean;
        mxRecords?: dns.MxRecord[];
    };
}

interface ValidationOptions {
    checkFormat?: boolean;
    checkDomain?: boolean;
    allowDisposable?: boolean;
    requireMxRecords?: boolean;
}

// Email Validation Result Class
class EmailValidationResult {
    private errors: string[] = [];
    private warnings: string[] = [];
    private details: Record<string, any> = {};

    addError(error: string): void {
        this.errors.push(error);
    }

    addWarning(warning: string): void {
        this.warnings.push(warning);
    }

    addDetail(key: string, value: any): void {
        this.details[key] = value;
    }

    isValid(): boolean {
        return this.errors.length === 0;
    }

    getErrors(): string[] {
        return [...this.errors];
    }

    getWarnings(): string[] {
        return [...this.warnings];
    }

    getDetails(): Record<string, any> {
        return { ...this.details };
    }

    getResult(): ValidationResult {
        return {
            isValid: this.isValid(),
            errors: this.getErrors(),
            warnings: this.getWarnings(),
            details: this.getDetails(),
        };
    }

    getMessage(): string {
        if (this.isValid()) {
            return 'Email is valid';
        }
        return this.errors.join(', ');
    }
}

// Email Validator Class
class EmailValidator {
    private options: ValidationOptions;
    private disposableDomains: Set<string>;

    constructor(options: ValidationOptions = {}) {
        this.options = {
            checkFormat: options.checkFormat ?? true,
            checkDomain: options.checkDomain ?? true,
            allowDisposable: options.allowDisposable ?? false,
            requireMxRecords: options.requireMxRecords ?? true,
        };

        // Common disposable email domains
        this.disposableDomains = new Set([
            'tempmail.com',
            '10minutemail.com',
            'guerrillamail.com',
            'mailinator.com',
            'throwaway.email',
            'temp-mail.org',
            'yopmail.com',
            'trashmail.com',
        ]);
    }

    // Extract domain from email
    private extractDomain(email: string): string {
        // Split only on the first '@' to support emails with multiple '@' in local part (escaped)
        const atIndex = email.indexOf('@');
        if (atIndex === -1 || atIndex === email.length - 1) return '';
        const domain = email.slice(atIndex + 1).toLowerCase();
        return domain || '';
    }

    // Validate email format
    private validateFormat(email: string, result: EmailValidationResult): void {
        if (!this.options.checkFormat) return;

        const isValidFormat = validator.isEmail(email, {
            allow_utf8_local_part: false,
            require_tld: true,
            allow_ip_domain: false,
        });

        result.addDetail('format', isValidFormat);

        if (!isValidFormat) {
            result.addError('Invalid email format');
            return;
        }

        // Additional format checks
        if (email.length > 254) {
            result.addError('Email address too long (max 254 characters)');
        }

        const atIndex = email.indexOf('@');
        // Check that '@' exists and it's not at the start or end
        if (atIndex > 0) {
            const localPart = email.substring(0, atIndex);
            if (localPart.length > 64) {
                result.addError('Local part too long (max 64 characters)');
            }
        }
    }


    // Check if domain is disposable
    private checkDisposableDomain(email: string, result: EmailValidationResult): void {
        const domain = this.extractDomain(email);

        if (this.disposableDomains.has(domain)) {
            if (!this.options.allowDisposable) {
                result.addError('Disposable email addresses are not allowed');
            } else {
                result.addWarning('This is a disposable email address');
            }
        };
    };

     

    // Check if domain exists via DNS MX records
    private async validateDomain(email: string, result: EmailValidationResult): Promise<void> {
        if (!this.options.checkDomain) return;

        const domain = this.extractDomain(email);

        if (!domain) {
            result.addError('Invalid domain');
            return;
        }

        try {
            const mxRecords = await resolveMx(domain);

            result.addDetail('domain', true);
            result.addDetail('mxRecords', mxRecords);

            if (this.options.requireMxRecords && (!mxRecords || mxRecords.length === 0)) {
                result.addError('No MX records found for domain');
                return;
            }

            // Sort MX records by priority (lower is higher priority)
            const sortedMx = mxRecords.sort((a, b) => a.priority - b.priority);
            result.addDetail('primaryMxServer', sortedMx[0]?.exchange);

        } catch (error: any) {
            result.addDetail('domain', false);

            if (error.code === 'ENOTFOUND') {
                result.addError('Domain does not exist');
            } else if (error.code === 'ENODATA') {
                result.addError('No MX records found for domain');
            } else {
                result.addError(`Domain validation failed: ${error.message}`);
            }
        }
    }

    // Validate email
    async validate(email: string): Promise<EmailValidationResult> {
        const result = new EmailValidationResult();

        // Trim and normalize email
        const normalizedEmail = email.trim().toLowerCase();

        // Step 1: Format validation
        this.validateFormat(normalizedEmail, result);

        // If format is invalid, no need to continue
        if (!result.isValid()) {
            return result;
        }

        // Step 2: Check disposable domains
        this.checkDisposableDomain(normalizedEmail, result);

        // Step 3: Domain validation
        await this.validateDomain(normalizedEmail, result);

        return result;
    }

    // Batch validate multiple emails
    async validateBatch(emails: string[]): Promise<Map<string, EmailValidationResult>> {
        const results = new Map<string, EmailValidationResult>();

        const promises = emails.map(async (email) => {
            const result = await this.validate(email);
            results.set(email, result);
        });

        await Promise.all(promises);
        return results;
    }

    // Add custom disposable domain
    addDisposableDomain(domain: string): void {
        this.disposableDomains.add(domain.toLowerCase());
    }

    // Remove disposable domain
    removeDisposableDomain(domain: string): void {
        this.disposableDomains.delete(domain.toLowerCase());
    }

    // Get all disposable domains
    getDisposableDomains(): string[] {
        return Array.from(this.disposableDomains);
    }
}


// Email Validation Service Class
class EmailValidationService {
    private validator: EmailValidator;
    private validationCache: Map<string, { result: EmailValidationResult; timestamp: number }>;
    private cacheExpiry: number; // in milliseconds

    constructor(options?: ValidationOptions, cacheExpiryMinutes: number = 60) {
        this.validator = new EmailValidator(options);
        this.validationCache = new Map();
        this.cacheExpiry = cacheExpiryMinutes * 60 * 1000;
    }

    // Validate with caching
    async validate(email: string, useCache: boolean = true): Promise<EmailValidationResult> {
        const normalizedEmail = email.trim().toLowerCase();

        // Check cache
        if (useCache) {
            const cached = this.validationCache.get(normalizedEmail);
            if (cached) {
                const isExpired = Date.now() - cached.timestamp > this.cacheExpiry;
                if (!isExpired) {
                    console.log(`📦 Using cached validation for: ${normalizedEmail}`);
                    return cached.result;
                } else {
                    this.validationCache.delete(normalizedEmail);
                }
            }
        }

        // Perform validation
        console.log(`🔍 Validating email: ${normalizedEmail}`);
        const result = await this.validator.validate(normalizedEmail);

        // Cache result
        if (useCache) {
            this.validationCache.set(normalizedEmail, {
                result,
                timestamp: Date.now(),
            });
        }

        return result;
    }

    // Quick validation (format only, no DNS check)
    async quickValidate(email: string): Promise<boolean> {
        const quickValidator = new EmailValidator({
            checkFormat: true,
            checkDomain: false,
        });
        const result = await quickValidator.validate(email);
        return result.isValid();
    }

    // Clear cache
    clearCache(): void {
        this.validationCache.clear();
    }

    // Get cache size
    getCacheSize(): number {
        return this.validationCache.size;
    }

    // Get validator instance
    getValidator(): EmailValidator {
        return this.validator;
    }
}

// Example Usage
// async function demonstrateEmailValidation() {
//   console.log('=== Email Validation Demo ===\n');

//   // Create validation service
//   const validationService = new EmailValidationService({
//     checkFormat: true,
//     checkDomain: true,
//     allowDisposable: false,
//     requireMxRecords: true,
//   });

//   // Test cases
//   const testEmails = [
//     'valid.email@gmail.com',
//     'invalid.email@',
//     'test@nonexistentdomain12345.com',
//     'user@tempmail.com', // Disposable
//     'verylongemailaddressthatexceedsthemaximumlengthallowedforemailaddresses@example.com',
//   ];

//   console.log('Testing individual emails:\n');

//   for (const email of testEmails) {
//     try {
//       const result = await validationService.validate(email);
//       console.log(`Email: ${email}`);
//       console.log(`Valid: ${result.isValid() ? '✅' : '❌'}`);
//       console.log(`Message: ${result.getMessage()}`);

//       if (result.getWarnings().length > 0) {
//         console.log(`Warnings: ${result.getWarnings().join(', ')}`);
//       }

//       const details = result.getDetails();
//       if (details.mxRecords && details.mxRecords.length > 0) {
//         console.log(`MX Records: ${details.mxRecords.length} found`);
//       }

//       console.log('---\n');
//     } catch (error) {
//       console.error(`Error validating ${email}:`, error);
//     }
//   }

//   // Quick validation
//   console.log('\nQuick validation (format only):');
//   const isQuickValid = await validationService.quickValidate('test@example.com');
//   console.log(`test@example.com format valid: ${isQuickValid ? '✅' : '❌'}`);

//   // Cache info
//   console.log(`\nCache size: ${validationService.getCacheSize()} entries`);
// }

// // Run demonstration
// demonstrateEmailValidation().catch(console.error);

export {
    EmailValidator,
    EmailValidationService,
    EmailValidationResult,
};