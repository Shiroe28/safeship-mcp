import type { Rule } from '../types.js';
import { fastapiRules } from './fastapi.js';
import { secretRules } from './secrets.js';
import { supabaseRules } from './supabase.js';

export const ALL_RULES: Rule[] = [...secretRules, ...supabaseRules, ...fastapiRules];
