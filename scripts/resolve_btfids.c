// SPDX-License-Identifier: GPL-2.0-only
/*
 * Fill in the BTF IDs of vmlinux
 *
 * BTF_ID() and friends (include/linux/btf_ids.h) put zeroed IDs into the
 * .BTF_ids section, and describe each of them with a symbol:
 *
 *	__BTF_ID__<struct|union|typedef|func>__<name>__<unique number>
 *	__BTF_ID__<set|set8>__<name>
 *
 * Look the names up in the .BTF section of the same file, store the type IDs,
 * and store the size of each set and sort it.
 *
 * This does what tools/bpf/resolve_btfids does, but needs nothing except libc,
 * so it builds wherever the other host programs in scripts/ build.
 */
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define PREFIX		"__BTF_ID__"
#define BTF_MAGIC	0xeB9F

struct btf_header {
	uint16_t magic;
	uint8_t version;
	uint8_t flags;
	uint32_t hdr_len;
	uint32_t type_off;
	uint32_t type_len;
	uint32_t str_off;
	uint32_t str_len;
};

struct btf_type {
	uint32_t name_off;
	uint32_t info;
	uint32_t size;
};

enum {
	KIND_INT = 1, KIND_PTR, KIND_ARRAY, KIND_STRUCT, KIND_UNION, KIND_ENUM,
	KIND_FWD, KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST, KIND_RESTRICT,
	KIND_FUNC, KIND_FUNC_PROTO, KIND_VAR, KIND_DATASEC, KIND_FLOAT,
	KIND_DECL_TAG, KIND_TYPE_TAG, KIND_ENUM64,
};

struct id {
	unsigned int kind;
	const char *name;
	size_t len;		/* length of the name without the number */
	uint32_t *where;
	uint32_t btf_id;
};

struct set {
	uint32_t *where;	/* points to the count */
	uint32_t cnt;
	int is_set8;
};

static const struct {
	const char *name;
	unsigned int kind;
} id_types[] = {
	{ "struct__",	KIND_STRUCT },
	{ "union__",	KIND_UNION },
	{ "typedef__",	KIND_TYPEDEF },
	{ "func__",	KIND_FUNC },
};

static const char *path;
static char *image;
static size_t image_size;
static struct id *ids;
static unsigned int nr_ids;
static struct set *sets;
static unsigned int nr_sets;

static void die(const char *fmt, ...)
{
	va_list args;

	fprintf(stderr, "resolve_btfids: %s: ", path);
	va_start(args, fmt);
	vfprintf(stderr, fmt, args);
	va_end(args);
	fputc('\n', stderr);
	exit(1);
}

static void *grow(void *array, unsigned int nr, size_t size)
{
	/* double the array whenever nr is a power of two */
	if (nr & (nr - 1))
		return array;
	array = realloc(array, (nr ? nr * 2 : 1) * size);
	if (!array)
		die("out of memory");
	return array;
}

static void *section_data(const Elf64_Shdr *sh)
{
	if (sh->sh_type == SHT_NOBITS || sh->sh_offset > image_size ||
	    sh->sh_size > image_size - sh->sh_offset)
		die("section outside of the file");
	return image + sh->sh_offset;
}

static void add_symbol(const char *name, const Elf64_Sym *sym,
		       const Elf64_Shdr *btf_ids)
{
	uint64_t off = sym->st_value - btf_ids->sh_addr;
	const char *type = name + strlen(PREFIX);
	const char *end;
	uint32_t *where;
	unsigned int i;

	if (off > btf_ids->sh_size || btf_ids->sh_size - off < 4 || off % 4)
		die("%s is outside of .BTF_ids", name);
	where = (uint32_t *)((char *)section_data(btf_ids) + off);

	if (!strncmp(type, "set__", 5) || !strncmp(type, "set8__", 6)) {
		struct set *set;

		/* the size of the symbol includes the count */
		if (sym->st_size < 4 || sym->st_size > btf_ids->sh_size - off)
			die("%s has a wrong size", name);
		sets = grow(sets, nr_sets, sizeof(*sets));
		set = &sets[nr_sets++];
		set->where = where;
		set->is_set8 = type[3] == '8';
		set->cnt = sym->st_size / (set->is_set8 ? 8 : 4) - 1;
		return;
	}

	for (i = 0; i < sizeof(id_types) / sizeof(id_types[0]); i++) {
		size_t len = strlen(id_types[i].name);
		struct id *id;

		if (strncmp(type, id_types[i].name, len))
			continue;
		name = type + len;
		/* cut off the unique number */
		end = strrchr(name, '_');
		if (!end || end <= name + 1 || end[-1] != '_')
			break;
		ids = grow(ids, nr_ids, sizeof(*ids));
		id = &ids[nr_ids++];
		id->kind = id_types[i].kind;
		id->name = name;
		id->len = end - 1 - name;
		id->where = where;
		id->btf_id = 0;
		return;
	}
	die("cannot parse symbol %s", type);
}

static int cmp_name(unsigned int kind, const char *name, size_t len,
		    const struct id *id)
{
	size_t min = len < id->len ? len : id->len;
	int ret;

	if (kind != id->kind)
		return kind < id->kind ? -1 : 1;
	ret = memcmp(name, id->name, min);
	if (ret)
		return ret;
	return len < id->len ? -1 : len > id->len;
}

static int cmp_ids(const void *a, const void *b)
{
	const struct id *id = a;

	return cmp_name(id->kind, id->name, id->len, b);
}

static int cmp_u32(const void *a, const void *b)
{
	uint32_t x, y;

	memcpy(&x, a, 4);
	memcpy(&y, b, 4);
	return x < y ? -1 : x > y;
}

/* All users of a type are neighbours, as the array is sorted */
static void found(unsigned int kind, const char *name, uint32_t btf_id)
{
	size_t len = strlen(name);
	unsigned int lo = 0, hi = nr_ids;

	while (lo < hi) {
		unsigned int mid = lo + (hi - lo) / 2;

		if (cmp_name(kind, name, len, &ids[mid]) > 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo < nr_ids && !cmp_name(kind, name, len, &ids[lo]) &&
	    ids[lo].btf_id) {
		fprintf(stderr,
			"resolve_btfids: multiple IDs found for '%s': %u, %u - using %u\n",
			name, ids[lo].btf_id, btf_id, ids[lo].btf_id);
		return;
	}
	for (; lo < nr_ids && !cmp_name(kind, name, len, &ids[lo]); lo++)
		ids[lo].btf_id = btf_id;
}

static size_t extra_size(unsigned int kind, unsigned int vlen)
{
	switch (kind) {
	case KIND_INT:
	case KIND_VAR:
	case KIND_DECL_TAG:
		return 4;
	case KIND_ARRAY:
		return 12;
	case KIND_STRUCT:
	case KIND_UNION:
	case KIND_DATASEC:
	case KIND_ENUM64:
		return vlen * 12;
	case KIND_ENUM:
	case KIND_FUNC_PROTO:
		return vlen * 8;
	case KIND_PTR:
	case KIND_FWD:
	case KIND_TYPEDEF:
	case KIND_VOLATILE:
	case KIND_CONST:
	case KIND_RESTRICT:
	case KIND_FUNC:
	case KIND_FLOAT:
	case KIND_TYPE_TAG:
		return 0;
	}
	die("BTF has unknown kind %u", kind);
	return 0;
}

static void read_btf(const Elf64_Shdr *sh)
{
	const char *data = section_data(sh);
	const struct btf_header *hdr = (const void *)data;
	const char *types, *end, *strings;
	uint32_t btf_id = 1;

	if (sh->sh_size < sizeof(*hdr) || hdr->magic != BTF_MAGIC ||
	    hdr->hdr_len > sh->sh_size ||
	    (uint64_t)hdr->hdr_len + hdr->type_off + hdr->type_len > sh->sh_size ||
	    (uint64_t)hdr->hdr_len + hdr->str_off + hdr->str_len > sh->sh_size ||
	    !hdr->str_len)
		die("malformed BTF header");

	types = data + hdr->hdr_len + hdr->type_off;
	end = types + hdr->type_len;
	strings = data + hdr->hdr_len + hdr->str_off;
	if (strings[hdr->str_len - 1])
		die("malformed BTF strings");

	for (; types < end; btf_id++) {
		const struct btf_type *type = (const void *)types;
		unsigned int kind;
		size_t size;

		if ((size_t)(end - types) < sizeof(*type))
			die("malformed BTF type %u", btf_id);
		kind = (type->info >> 24) & 0x1f;
		size = sizeof(*type) + extra_size(kind, type->info & 0xffff);
		if ((size_t)(end - types) < size ||
		    type->name_off >= hdr->str_len)
			die("malformed BTF type %u", btf_id);
		if (kind == KIND_STRUCT || kind == KIND_UNION ||
		    kind == KIND_TYPEDEF || kind == KIND_FUNC)
			found(kind, strings + type->name_off, btf_id);
		types += size;
	}
}

int main(int argc, char **argv)
{
	const Elf64_Shdr *sections, *symtab = NULL, *btf = NULL, *btf_ids = NULL;
	const uint16_t one = 1;
	const Elf64_Ehdr *ehdr;
	const Elf64_Sym *syms;
	const char *names;
	struct stat st;
	size_t i, n;
	int fd;

	if (argc != 2) {
		fprintf(stderr, "usage: resolve_btfids vmlinux\n");
		return 1;
	}
	path = argv[1];

	fd = open(path, O_RDWR);
	if (fd < 0 || fstat(fd, &st))
		die("%s", strerror(errno));
	image_size = st.st_size;
	if (image_size < sizeof(*ehdr))
		die("not an ELF file");
	image = mmap(NULL, image_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (image == MAP_FAILED)
		die("%s", strerror(errno));

	ehdr = (const void *)image;
	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) ||
	    ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
	    ehdr->e_ident[EI_DATA] != ELFDATA2LSB || !*(const char *)&one)
		die("only 64 bit little endian is supported");
	if (ehdr->e_shoff > image_size || ehdr->e_shstrndx >= ehdr->e_shnum ||
	    ehdr->e_shnum * sizeof(*sections) > image_size - ehdr->e_shoff)
		die("malformed section headers");

	sections = (const void *)(image + ehdr->e_shoff);
	names = section_data(&sections[ehdr->e_shstrndx]);
	for (i = 0; i < ehdr->e_shnum; i++) {
		const char *name = names + sections[i].sh_name;

		if (sections[i].sh_type == SHT_SYMTAB)
			symtab = &sections[i];
		else if (!strcmp(name, ".BTF"))
			btf = &sections[i];
		else if (!strcmp(name, ".BTF_ids"))
			btf_ids = &sections[i];
	}
	if (!btf_ids || !btf_ids->sh_size)
		return 0;
	if (!symtab || symtab->sh_link >= ehdr->e_shnum)
		die("no symbols");
	if (!btf)
		die("no BTF");

	syms = section_data(symtab);
	names = section_data(&sections[symtab->sh_link]);
	n = symtab->sh_size / sizeof(*syms);
	for (i = 0; i < n; i++) {
		const char *name = names + syms[i].st_name;

		if (syms[i].st_shndx == btf_ids - sections &&
		    !strncmp(name, PREFIX, strlen(PREFIX)))
			add_symbol(name, &syms[i], btf_ids);
	}

	qsort(ids, nr_ids, sizeof(*ids), cmp_ids);
	read_btf(btf);

	for (i = 0; i < nr_ids; i++) {
		/* The list keeps a zero, which matches no type */
		if (!ids[i].btf_id)
			fprintf(stderr, "resolve_btfids: unresolved symbol %.*s\n",
				(int)ids[i].len, ids[i].name);
		*ids[i].where = ids[i].btf_id;
	}

	for (i = 0; i < nr_sets; i++) {
		uint32_t *where = sets[i].where;

		*where = sets[i].cnt;
		/* struct btf_id_set8 has flags after the count and after IDs */
		if (sets[i].is_set8)
			qsort(where + 2, sets[i].cnt, 8, cmp_u32);
		else
			qsort(where + 1, sets[i].cnt, 4, cmp_u32);
	}

	if (msync(image, image_size, MS_SYNC))
		die("%s", strerror(errno));
	return 0;
}
