import { createClient } from '@supabase/supabase-js';

export const admin = createClient('http://localhost:54321', process.env.SUPABASE_SERVICE_ROLE_KEY!);
