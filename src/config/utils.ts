const FALSEY = ['n', 'no', 'false', '0', 'off'];

export const bool = (
  param?: any,
  defaultValue?: boolean,
): boolean | undefined => {
  const normalized = typeof param === 'string' ? param.trim() : param;
  if (normalized === undefined || normalized === '') return defaultValue;
  if (normalized && typeof normalized === 'string')
    return !FALSEY.includes(normalized.toLowerCase());
  return !!normalized;
};

export const num = (param?: string): number | undefined => {
  const trimmed = param?.trim();
  return trimmed === undefined || trimmed === '' ? undefined : +trimmed;
};
