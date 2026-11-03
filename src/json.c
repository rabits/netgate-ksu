/* SPDX-License-Identifier: GPL-2.0 — json.c: minimal read-only JSON parser */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

typedef struct { const char *p, *end; int err; } jp;

static jval *parse_val(jp *s);

static void skip_ws(jp *s)
{
	while (s->p < s->end && (*s->p == ' ' || *s->p == '\t' || *s->p == '\n' ||
	                         *s->p == '\r'))
		s->p++;
}

static char *parse_str_raw(jp *s)
{
	if (s->p >= s->end || *s->p != '"') { s->err = 1; return NULL; }
	s->p++;
	size_t cap = 32, len = 0;
	char *b = malloc(cap);
	while (s->p < s->end && *s->p != '"') {
		char c = *s->p++;
		if (c == '\\') {
			if (s->p >= s->end) { s->err = 1; break; }
			char e = *s->p++;
			switch (e) {
			case 'n': c = '\n'; break;
			case 'r': c = '\r'; break;
			case 't': c = '\t'; break;
			case 'b': c = '\b'; break;
			case 'f': c = '\f'; break;
			case '/': c = '/'; break;
			case '"': c = '"'; break;
			case '\\': c = '\\'; break;
			case 'u': {
				/* keep \uXXXX as-is textual (ascii configs) */
				if (s->end - s->p < 4) { s->err = 1; break; }
				char u[6] = { '\\', 'u', 0 };
				memcpy(u + 2, s->p, 4);
				s->p += 4;
				c = (char)strtol(u + 2, NULL, 16);
				if (c == 0) c = '?';
				break;
			}
			default: s->err = 1; break;
			}
		}
		if (len + 2 > cap) {
			cap *= 2;
			b = realloc(b, cap);
		}
		b[len++] = c;
	}
	if (s->p >= s->end || *s->p != '"')
		s->err = 1;
	else
		s->p++;
	b[len] = 0;
	return s->err ? (free(b), NULL) : b;
}

static jval *new_val(char kind)
{
	jval *v = calloc(1, sizeof(jval));
	v->kind = kind;
	return v;
}

static jval *parse_obj(jp *s, int is_arr)
{
	jval *root = new_val(is_arr ? 'A' : 'O');
	s->p++; /* { or [ */
	skip_ws(s);
	if (s->p < s->end && *s->p == (is_arr ? ']' : '}')) { s->p++; return root; }
	jval *tail = NULL;
	for (;;) {
		char *key = NULL;
		if (!is_arr) {
			key = parse_str_raw(s);
			if (!key) { s->err = 1; break; }
			skip_ws(s);
			if (s->p >= s->end || *s->p != ':') { s->err = 1; free(key); break; }
			s->p++;
			skip_ws(s);
		}
		jval *v = parse_val(s);
		if (!v) { s->err = 1; free(key); break; }
		v->key = key;
		if (tail)
			tail->next = v;
		else
			root->child = v;
		tail = v;
		skip_ws(s);
		if (s->p < s->end && *s->p == ',') { s->p++; skip_ws(s); continue; }
		if (s->p < s->end && *s->p == (is_arr ? ']' : '}')) { s->p++; break; }
		s->err = 1;
		break;
	}
	if (s->err) {
		json_free(root);
		return NULL;
	}
	return root;
}

static jval *parse_val(jp *s)
{
	skip_ws(s);
	if (s->p >= s->end) { s->err = 1; return NULL; }
	char c = *s->p;
	if (c == '{') return parse_obj(s, 0);
	if (c == '[') return parse_obj(s, 1);
	if (c == '"') {
		jval *v = new_val('S');
		v->str = parse_str_raw(s);
		if (!v->str) { json_free(v); s->err = 1; return NULL; }
		return v;
	}
	if (!strncmp(s->p, "true", 4))  { s->p += 4; jval *v = new_val('B'); v->num = 1; return v; }
	if (!strncmp(s->p, "false", 5)) { s->p += 5; jval *v = new_val('B'); v->num = 0; return v; }
	if (!strncmp(s->p, "null", 4))  { s->p += 4; return new_val('Z'); }
	char *endp;
	double d = strtod(s->p, &endp);
	if (endp != s->p) {
		s->p = endp;
		jval *v = new_val('N');
		v->num = d;
		return v;
	}
	s->err = 1;
	return NULL;
}

jval *json_parse(const char *buf, size_t len)
{
	jp s = { buf, buf + len, 0 };
	jval *v = parse_val(&s);
	if (s.err)
		return NULL;
	return v;
}

void json_free(jval *v)
{
	while (v) {
		jval *nx = v->next;
		free(v->key);
		free(v->str);
		json_free(v->child);
		free(v);
		v = nx;
	}
}

jval *jobj_get(jval *obj, const char *key)
{
	if (!obj || obj->kind != 'O')
		return NULL;
	for (jval *v = obj->child; v; v = v->next)
		if (v->key && !strcmp(v->key, key))
			return v;
	return NULL;
}

const char *jstr(jval *obj, const char *key)
{
	jval *v = jobj_get(obj, key);
	return (v && v->kind == 'S') ? v->str : NULL;
}

double jnum(jval *obj, const char *key, double dflt)
{
	jval *v = jobj_get(obj, key);
	if (!v)
		return dflt;
	if (v->kind == 'N' || v->kind == 'B')
		return v->num;
	if (v->kind == 'S' && v->str)
		return atof(v->str);
	return dflt;
}

int jbool(jval *obj, const char *key, int dflt)
{
	jval *v = jobj_get(obj, key);
	if (!v)
		return dflt;
	if (v->kind == 'B' || v->kind == 'N')
		return v->num != 0;
	if (v->kind == 'S')
		return !strcmp(v->str, "true") || !strcmp(v->str, "1");
	return dflt;
}
