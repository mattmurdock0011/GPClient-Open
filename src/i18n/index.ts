import { tr } from "./tr";
import { en } from "./en";
import type { LanguageCode } from "../types/vpn";

export type Dictionary = typeof tr | typeof en;

export function getDictionary(lang: LanguageCode): Dictionary {
  return lang === "en" ? en : tr;
}
