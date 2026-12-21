import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

const NAME_PATTERN = '^[a-z][a-z0-9._-]{0,63}$';

export class RoleBodyDoc {
  @ApiProperty({ pattern: NAME_PATTERN, example: 'editor' })
  name!: string;

  @ApiPropertyOptional({ type: String, maxLength: 500, nullable: true })
  description?: string | null;
}

export class PermissionBodyDoc extends RoleBodyDoc {
  @ApiProperty({
    type: [String],
    minItems: 1,
    maxItems: 64,
    uniqueItems: true,
    example: ['read', 'update'],
  })
  actions!: string[];
}

export class CreateGrantBodyDoc {
  @ApiProperty({ format: 'uuid' })
  roleId!: string;

  @ApiProperty({ format: 'uuid' })
  permissionId!: string;

  @ApiPropertyOptional({
    type: [String],
    uniqueItems: true,
    description: 'Omitted or empty grants allActions',
  })
  actions?: string[];
}

export class UpdateGrantBodyDoc {
  @ApiPropertyOptional({
    type: [String],
    uniqueItems: true,
    description: 'Omitted or empty grants allActions',
  })
  actions?: string[];
}

export class UserRolesBodyDoc {
  @ApiProperty({ type: [String], format: 'uuid', uniqueItems: true })
  roleIds!: string[];
}

export class RoleDoc {
  @ApiProperty({ format: 'uuid' })
  id!: string;

  @ApiProperty()
  name!: string;

  @ApiProperty({ type: String, nullable: true })
  description!: string | null;

  @ApiProperty({ format: 'date-time' })
  createdAt!: string;

  @ApiProperty({ format: 'date-time' })
  updatedAt!: string;
}

export class PermissionDoc extends RoleDoc {
  @ApiProperty({ type: [String] })
  actions!: string[];
}

export class GrantDoc {
  @ApiProperty({ format: 'uuid' })
  id!: string;

  @ApiProperty({ format: 'uuid' })
  roleId!: string;

  @ApiProperty({ format: 'uuid' })
  permissionId!: string;

  @ApiProperty()
  allActions!: boolean;

  @ApiProperty({ type: [String] })
  actions!: string[];

  @ApiProperty({ format: 'date-time' })
  createdAt!: string;

  @ApiProperty({ format: 'date-time' })
  updatedAt!: string;
}

export class UserRolesDoc {
  @ApiProperty({ format: 'uuid' })
  userId!: string;

  @ApiProperty({ type: [String], format: 'uuid' })
  roleIds!: string[];
}

export class RbacErrorDoc {
  @ApiProperty()
  code!: string;

  @ApiProperty()
  message!: string;
}
