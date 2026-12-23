const STATE_ERROR_BRAND = Symbol.for('@go-mondo/auth-js/StateError');

function isBrandedStateError(
  calledCtor: { prototype: object },
  ownCtor: { prototype: object },
  brandName: string,
  instance: unknown,
): boolean {
  if (typeof instance !== 'object' || instance === null) {
    return false;
  }
  if (Object.prototype.isPrototypeOf.call(calledCtor.prototype, instance)) {
    return true;
  }
  return (
    calledCtor === ownCtor &&
    (instance as Record<symbol, unknown>)[STATE_ERROR_BRAND] === brandName
  );
}

/**
 * Error used when the callback response is missing a `state` parameter.
 */
export class MissingStateParamError extends Error {
  static message = 'Missing state parameter in Authorization Response.';
  status = 400;
  statusCode = 400;

  constructor() {
    /* c8 ignore next */
    super(MissingStateParamError.message);
    Object.setPrototypeOf(this, new.target.prototype);
    Object.defineProperty(this, STATE_ERROR_BRAND, {
      value: 'MissingStateParamError',
      enumerable: false,
    });
  }

  static [Symbol.hasInstance](instance: unknown): boolean {
    return isBrandedStateError(
      // biome-ignore lint/complexity/noThisInStatic: respect user-defined subclasses
      this,
      MissingStateParamError,
      'MissingStateParamError',
      instance,
    );
  }
}

/**
 * Error used when the callback response state does not match the login
 * transaction.
 */
export class MismatchedStateParamError extends Error {
  static message = 'State parameter mismatch in Authorization Response.';
  status = 400;
  statusCode = 400;

  constructor() {
    /* c8 ignore next */
    super(MismatchedStateParamError.message);
    Object.setPrototypeOf(this, new.target.prototype);
    Object.defineProperty(this, STATE_ERROR_BRAND, {
      value: 'MismatchedStateParamError',
      enumerable: false,
    });
  }

  static [Symbol.hasInstance](instance: unknown): boolean {
    return isBrandedStateError(
      // biome-ignore lint/complexity/noThisInStatic: respect user-defined subclasses
      this,
      MismatchedStateParamError,
      'MismatchedStateParamError',
      instance,
    );
  }
}

/**
 * Error used when transaction state exists but cannot be parsed.
 */
export class MalformedStateCookieError extends Error {
  static message = 'Your state cookie is not valid JSON.';
  status = 400;
  statusCode = 400;

  constructor() {
    /* c8 ignore next */
    super(MalformedStateCookieError.message);
    Object.setPrototypeOf(this, new.target.prototype);
    Object.defineProperty(this, STATE_ERROR_BRAND, {
      value: 'MalformedStateCookieError',
      enumerable: false,
    });
  }

  static [Symbol.hasInstance](instance: unknown): boolean {
    return isBrandedStateError(
      // biome-ignore lint/complexity/noThisInStatic: respect user-defined subclasses
      this,
      MalformedStateCookieError,
      'MalformedStateCookieError',
      instance,
    );
  }
}

/**
 * Error used when the callback cannot find the login transaction cookie.
 */
export class MissingStateCookieError extends Error {
  static message =
    'Missing state cookie from login request (check login URL, callback URL and cookie config).';
  status = 400;
  statusCode = 400;

  constructor() {
    /* c8 ignore next */
    super(MissingStateCookieError.message);
    Object.setPrototypeOf(this, new.target.prototype);
    Object.defineProperty(this, STATE_ERROR_BRAND, {
      value: 'MissingStateCookieError',
      enumerable: false,
    });
  }

  static [Symbol.hasInstance](instance: unknown): boolean {
    return isBrandedStateError(
      // biome-ignore lint/complexity/noThisInStatic: respect user-defined subclasses
      this,
      MissingStateCookieError,
      'MissingStateCookieError',
      instance,
    );
  }
}
