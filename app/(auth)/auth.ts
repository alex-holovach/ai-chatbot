import { compare } from "bcrypt-ts";
import NextAuth, { type DefaultSession } from "next-auth";
import type { DefaultJWT } from "next-auth/jwt";
import Credentials from "next-auth/providers/credentials";
import { DUMMY_PASSWORD } from "@/lib/constants";
import { createGuestUser, getUser } from "@/lib/db/queries";
import {
  instrumentAuthorizeCallback,
  instrumentJWTCallback,
  instrumentNextAuth,
  instrumentSessionCallback,
} from "@/lib/auth/instrumentation";
import { authConfig } from "./auth.config";

export type UserType = "guest" | "regular";

declare module "next-auth" {
  interface Session extends DefaultSession {
    user: {
      id: string;
      type: UserType;
    } & DefaultSession["user"];
  }

  // biome-ignore lint/nursery/useConsistentTypeDefinitions: "Required"
  interface User {
    id?: string;
    email?: string | null;
    type: UserType;
  }
}

declare module "next-auth/jwt" {
  interface JWT extends DefaultJWT {
    id: string;
    type: UserType;
  }
}

const authInstance = NextAuth({
  ...authConfig,
  providers: [
    Credentials({
      credentials: {},
      authorize: instrumentAuthorizeCallback(
        async ({ email, password }: any) => {
          const users = await getUser(email);

          if (users.length === 0) {
            await compare(password, DUMMY_PASSWORD);
            return null;
          }

          const [user] = users;

          if (!user.password) {
            await compare(password, DUMMY_PASSWORD);
            return null;
          }

          const passwordsMatch = await compare(password, user.password);

          if (!passwordsMatch) {
            return null;
          }

          return { ...user, type: "regular" };
        },
        "credentials"
      ),
    }),
    Credentials({
      id: "guest",
      credentials: {},
      authorize: instrumentAuthorizeCallback(async () => {
        const [guestUser] = await createGuestUser();
        return { ...guestUser, type: "guest" };
      }, "guest"),
    }),
  ],
  callbacks: {
    jwt: instrumentJWTCallback(({ token, user }) => {
      if (user) {
        token.id = user.id as string;
        token.type = user.type;
      }

      return token;
    }),
    session: instrumentSessionCallback(({ session, token }) => {
      if (session.user) {
        session.user.id = token.id;
        session.user.type = token.type;
      }

      return session;
    }),
  },
});

export const {
  handlers: { GET, POST },
  auth,
  signIn,
  signOut,
} = instrumentNextAuth(authInstance);
