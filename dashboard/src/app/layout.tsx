import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AuthGuard — Access-Control Testing Console",
  description: "Automated broken object-level authorization testing and benchmark scorecard.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#090d14] text-slate-100 antialiased">{children}</body>
    </html>
  );
}
