/** Substituted for a provider credential in errors, bodies, and logs. */
export const REDACTED_TOKEN = "[REDACTED_ClassifiedToken]";

/**
 * Remove every copy of a secret from text that might be printed.
 * An empty needle is returned unchanged so split does not rewrite the string.
 */
export const redactSecret = (text: string, secret: string): string => {
  if (secret.length === 0) {
    return text;
  }
  return text.split(secret).join(REDACTED_TOKEN);
};
