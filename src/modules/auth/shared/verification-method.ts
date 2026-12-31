import type { ValueOf } from '@/common/types';

export const VERIFICATION_METHODS = {
  OTP: 'otp',
  MAGIC_LINK: 'magic_link',
} as const;

export type VerificationMethod = ValueOf<typeof VERIFICATION_METHODS>;
