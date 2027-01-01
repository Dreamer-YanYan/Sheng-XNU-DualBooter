/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef PIANO_SELECTOR_FDT_H
#define PIANO_SELECTOR_FDT_H

#define PIANO_FDT_MAX (64u << 20)

static inline unsigned piano_fdt_u32(const unsigned char *p)
{
	return (unsigned)p[0] << 24 | (unsigned)p[1] << 16 | (unsigned)p[2] << 8 | p[3];
}

static inline unsigned piano_fdt_string_len(const unsigned char *p, unsigned size)
{
	unsigned i = 0;
	while (i < size && p[i])
		i++;
	return i;
}

static inline int piano_fdt_arg(const unsigned char *p, unsigned size, const char *arg, unsigned len)
{
	unsigned i = 0, end, j;
	if (!size || piano_fdt_string_len(p, size) != size - 1)
		return -1;
	size--;
	while (i < size) {
		while (i < size && (p[i] == ' ' || p[i] == '\t'))
			i++;
		end = i;
		while (end < size && p[end] != ' ' && p[end] != '\t')
			end++;
		if (end - i == len) {
			for (j = 0; j < len && p[i + j] == (unsigned char)arg[j]; j++)
				;
			if (j == len)
				return 1;
		}
		i = end;
	}
	return 0;
}

/* Match a complete token in /chosen/bootargs. Invalid FDT -> -1 (take stock). */
static inline int piano_fdt_has_bootarg(const unsigned char *fdt, unsigned available, const char *arg, unsigned len)
{
	unsigned total, pos, end, strings, strings_size, structure_size, depth = 0;
	int root = 0, chosen = 0, seen_chosen = 0, match = -1;

	if (!fdt || available < 40 || piano_fdt_u32(fdt) != 0xd00dfeedu)
		return -1;
	total = piano_fdt_u32(fdt + 4);
	pos = piano_fdt_u32(fdt + 8);
	strings = piano_fdt_u32(fdt + 12);
	if (total < 40 || total > available || total > PIANO_FDT_MAX ||
	    piano_fdt_u32(fdt + 20) < 17 || piano_fdt_u32(fdt + 24) > 17)
		return -1;
	strings_size = piano_fdt_u32(fdt + 32);
	structure_size = piano_fdt_u32(fdt + 36);
	if (pos < 40 || pos % 4 || structure_size % 4 || strings < pos ||
	    strings > total || structure_size > strings - pos || strings_size > total - strings)
		return -1;
	end = pos + structure_size;
	while (pos < end) {
		unsigned token = piano_fdt_u32(fdt + pos);
		pos += 4;
		if (token == 1) {	/* FDT_BEGIN_NODE */
			unsigned n = piano_fdt_string_len(fdt + pos, end - pos);
			if (n == end - pos || (!depth && (root || n)))
				return -1;
			root = 1;
			depth++;
			if (depth == 2) {
				chosen = n == 6 && fdt[pos] == 'c' && fdt[pos + 1] == 'h' &&
					fdt[pos + 2] == 'o' && fdt[pos + 3] == 's' &&
					fdt[pos + 4] == 'e' && fdt[pos + 5] == 'n';
				if (chosen && seen_chosen)
					return -1;
				seen_chosen |= chosen;
			}
			pos += (n + 4) & ~3u;
		} else if (token == 2) {	/* FDT_END_NODE */
			if (!depth)
				return -1;
			depth--;
		} else if (token == 3) {	/* FDT_PROP */
			unsigned n, name;
			if (!depth || end - pos < 8)
				return -1;
			n = piano_fdt_u32(fdt + pos);
			name = piano_fdt_u32(fdt + pos + 4);
			pos += 8;
			if (n > end - pos || name >= strings_size)
				return -1;
			if (chosen && depth == 2 && strings_size - name >= 9) {
				const unsigned char *s = fdt + strings + name;
				if (s[0] == 'b' && s[1] == 'o' && s[2] == 'o' && s[3] == 't' &&
				    s[4] == 'a' && s[5] == 'r' && s[6] == 'g' && s[7] == 's' && !s[8]) {
					if (match >= 0)
						return -1;
					match = piano_fdt_arg(fdt + pos, n, arg, len);
					if (match < 0)
						return -1;
				}
			}
			pos += (n + 3) & ~3u;
		} else if (token == 9) {	/* FDT_END */
			return root && !depth ? match > 0 : -1;
		} else if (token != 4) {	/* FDT_NOP is skippable */
			return -1;
		}
	}
	return -1;
}

static inline void piano_fdt_store_be32(unsigned char *p, unsigned v)
{
	p[0] = (unsigned char)(v >> 24);
	p[1] = (unsigned char)(v >> 16);
	p[2] = (unsigned char)(v >> 8);
	p[3] = (unsigned char)v;
}

static inline void piano_fdt_store_be64(unsigned char *p, unsigned long long v)
{
	piano_fdt_store_be32(p, (unsigned)(v >> 32));
	piano_fdt_store_be32(p + 4, (unsigned)v);
}

/* Point /chosen linux,initrd-start/end at a segment of the loaded kernel.
 * Only properties that already exist with a 4- or 8-byte value are rewritten;
 * returns 0 on success, -1 when the node or a property is missing. */
static inline int piano_fdt_set_initrd(unsigned char *fdt, unsigned available,
				       unsigned long long start, unsigned long long stop)
{
	unsigned total, pos, end, strings, strings_size, structure_size, depth = 0;
	int root = 0, chosen = 0, have_start = 0, have_end = 0;

	if (!fdt || available < 40 || piano_fdt_u32(fdt) != 0xd00dfeedu)
		return -1;
	total = piano_fdt_u32(fdt + 4);
	pos = piano_fdt_u32(fdt + 8);
	strings = piano_fdt_u32(fdt + 12);
	if (total < 40 || total > available || total > PIANO_FDT_MAX ||
	    piano_fdt_u32(fdt + 20) < 17 || piano_fdt_u32(fdt + 24) > 17)
		return -1;
	strings_size = piano_fdt_u32(fdt + 32);
	structure_size = piano_fdt_u32(fdt + 36);
	if (pos < 40 || pos % 4 || structure_size % 4 || strings < pos ||
	    strings > total || structure_size > strings - pos || strings_size > total - strings)
		return -1;
	end = pos + structure_size;
	while (pos < end) {
		unsigned token = piano_fdt_u32(fdt + pos);
		pos += 4;
		if (token == 1) {	/* FDT_BEGIN_NODE */
			unsigned n = piano_fdt_string_len(fdt + pos, end - pos);
			if (n == end - pos)
				return -1;
			if (!depth)
				root = n == 0;
			depth++;
			if (depth == 2)
				chosen = n == 6 && fdt[pos] == 'c' && fdt[pos + 1] == 'h' &&
					 fdt[pos + 2] == 'o' && fdt[pos + 3] == 's' &&
					 fdt[pos + 4] == 'e' && fdt[pos + 5] == 'n';
			pos += (n + 4) & ~3u;
		} else if (token == 2) {	/* FDT_END_NODE */
			if (!depth)
				return -1;
			depth--;
			if (!depth)
				chosen = 0;
		} else if (token == 3) {	/* FDT_PROP */
			unsigned n, name;
			if (!depth || end - pos < 8)
				return -1;
			n = piano_fdt_u32(fdt + pos);
			name = piano_fdt_u32(fdt + pos + 4);
			pos += 8;
			if (n > end - pos || name >= strings_size)
				return -1;
			if (chosen && depth == 2 && (n == 4 || n == 8) &&
			    strings_size - name >= 18) {
				const unsigned char *s = fdt + strings + name;
				unsigned long long value = start;
				int is_start = s[0] == 'l' && s[1] == 'i' && s[2] == 'n' &&
					       s[3] == 'u' && s[4] == 'x' && s[5] == ',' &&
					       s[6] == 'i' && s[7] == 'n' && s[8] == 'i' &&
					       s[9] == 't' && s[10] == 'r' && s[11] == 'd' &&
					       s[12] == '-';
				int is_end = is_start && s[13] == 'e' && s[14] == 'n' &&
					     s[15] == 'd' && s[16] == 0;
				is_start = is_start && s[13] == 's' && s[14] == 't' &&
					   s[15] == 'a' && s[16] == 'r' && s[17] == 't' &&
					   s[18] == 0;
				if (is_start || is_end) {
					if (!is_start)
						value = stop;
					if (n == 4) {
						if (value >> 32)
							return -1;
						piano_fdt_store_be32(fdt + pos, (unsigned)value);
					} else {
						piano_fdt_store_be64(fdt + pos, value);
					}
					if (is_start)
						have_start++;
					else
						have_end++;
				}
			}
			pos += (n + 3) & ~3u;
		} else if (token == 9) {	/* FDT_END */
			return root && !depth && have_start == 1 && have_end == 1 ? 0 : -1;
		} else if (token != 4) {	/* FDT_NOP */
			return -1;
		}
	}
	return -1;
}

#endif
