export class UserEmailTakenError extends Error {
  constructor() {
    super('A user with this email already exists.');
    this.name = new.target.name;
  }
}

export class UserActivationNotAllowedError extends Error {
  constructor() {
    super('The user cannot be activated from its current status.');
    this.name = new.target.name;
  }
}
