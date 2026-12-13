"use client";
import { createClient } from '@supabase/supabase-js';

export function Widget() {
  const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);
  const debug = process.env.NODE_ENV === 'development';
  return <p>{debug ? 'dev' : String(!!supabase)}</p>;
}
