export const labels = {
  passwordLabel: "Enter your password",
  tokenHeader: "x-auth-token",
  secretName: "STRIPE_SECRET_KEY",
};

export const storage = {
  tokenKey: "auth_token",
  passwordField: "password",
  sessionTokenKey: "sessionToken",
};

const apiKey = process.env.API_KEY;
const secret = "changeme";
const password = "xxxxxxxxxxxx";
const token = "your-token-here";
const clientSecret = "${CLIENT_SECRET}";
const accessToken = "aaaaaaaaaaaa";
const isTokenValid = "q7Rk2Lx9Vm4Tz8Wp";

export const settings = { apiKey, secret, password, token, clientSecret, accessToken, isTokenValid };
