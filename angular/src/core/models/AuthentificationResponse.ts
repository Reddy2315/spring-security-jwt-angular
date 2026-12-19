export interface AuthenticationResponse {
  name: string;
  role: string;
  access_token: string;
  token_type?: string;
  expires_in?: number;
}
