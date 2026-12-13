import { auth } from '@/auth';
import { db } from '@/lib/db';

export async function GET() {
  return Response.json(await db.post.findMany());
}

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const body = await req.json();
  return Response.json(await db.post.create({ data: { ...body, authorId: session.user.id } }));
}
