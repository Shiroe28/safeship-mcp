import { db } from '@/lib/db';

export async function GET() {
  return Response.json(await db.post.findMany());
}

export async function POST(req: Request) {
  const body = await req.json();
  const post = await db.post.create({ data: body });
  return Response.json(post);
}

export const DELETE = async (req: Request) => {
  const { id } = await req.json();
  await db.post.delete({ where: { id } });
  return new Response(null, { status: 204 });
};
