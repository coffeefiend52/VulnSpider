/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** The API's origin; defaults to http://localhost:5000 (see api.ts). */
  readonly VITE_API_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
