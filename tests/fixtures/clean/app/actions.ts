'use server';
import { getUser } from '@/lib/auth';
import { db } from '@/lib/db';

export async function deletePost(id: string) {
  const user = await getUser();
  if (!user) throw new Error('Unauthorized');
  await db.post.delete({ where: { id, authorId: user.id } });
}
