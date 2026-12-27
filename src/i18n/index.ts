import { en } from "./en";
import { de } from "./de";
import { es } from "./es";
import { fr } from "./fr";
import { tr } from "./tr";
import type { LanguageCode } from "../types/vpn";

type DeepString<T> = {
  readonly [K in keyof T]: T[K] extends string ? string : DeepString<T[K]>;
};

export type Dictionary = DeepString<typeof en>;

export function getDictionary(lang: LanguageCode): Dictionary {
  switch (lang) {
    case "tr":
      return tr;
    case "de":
      return de;
    case "es":
      return es;
    case "fr":
      return fr;
    default:
      return en;
  }
}
