import { ApiProperty } from '@nestjs/swagger';
import {
  USER_STATUSES,
  type UserStatus,
} from '@auth/domain/entities/user.entity';

export class UserProfileResponse {
  @ApiProperty({ type: String, description: 'Immutable user identifier.' })
  id!: string;

  @ApiProperty({
    type: String,
    format: 'email',
    description: 'Normalized lowercase email address.',
  })
  email!: string;

  @ApiProperty({ type: String, nullable: true, maxLength: 80 })
  displayName!: string | null;

  @ApiProperty({
    type: String,
    format: 'uri',
    nullable: true,
    description:
      'HTTPS URL of the protected photo endpoint; null when there is no photo or the user is deleting/deleted.',
  })
  photoUrl!: string | null;

  @ApiProperty({ enum: Object.values(USER_STATUSES) })
  status!: UserStatus;

  @ApiProperty({ type: String, format: 'date-time' })
  createdAt!: string;

  @ApiProperty({ type: String, format: 'date-time' })
  updatedAt!: string;
}

export const USERS_ERROR_SCHEMA = {
  type: 'object',
  required: ['code', 'message'],
  properties: { code: { type: 'string' }, message: { type: 'string' } },
};
