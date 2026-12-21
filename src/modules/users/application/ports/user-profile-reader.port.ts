import type {
  UserPhotoRecord,
  UserProfileRecord,
} from '@/modules/users/domain/policies/user-profile.policy';

export const USER_PROFILE_READER_PORT = Symbol('USER_PROFILE_READER_PORT');

export interface UserProfileReaderPort {
  findProfile(userId: string): Promise<UserProfileRecord | null>;
  findPhotoRef(userId: string): Promise<UserPhotoRecord | null>;
}
