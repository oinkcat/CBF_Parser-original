#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>

#define SIGNATURE_LENGTH 8
#define CLSID_LENGTH 16

#define MIN(x,y) x < y ? x : y;

const uint64_t CBF_SIGNATURE = 0xE11AB1A1E011CFD0;
const int DIFAT_COUNT = 109;
const int MINIFAT_SECTOR_SIZE = 64;

// Sector type in FAT
enum SECTOR_TYPE {
    ST_MAXREG = 0xfffffffa,
    ST_NA = 0xfffffffb,
    ST_DIFSECT = 0xfffffffc,
    ST_FATSECT = 0xfffffffd,
    ST_ENDOFCHAIN = 0xfffffffe,
    ST_FREESECT = 0xffffffff
};

// Stream ids
enum STREAM_ID {
    SID_MAX = 0xfffffffa,
    SID_NULL = 0xffffffff
};

// Directory entry types
enum ENTRY_TYPE {
    ET_UNALLOCATED = 0,
    ET_ROOT = 5
};

#pragma pack(2)

// File header
typedef struct {
    uint64_t signature;
    uint8_t clsid[CLSID_LENGTH];
    uint16_t minor_version;
    uint16_t major_version;
    uint16_t byte_order;
    uint16_t sector_size;
    uint16_t mini_sector_size;
    uint8_t reserved[6];
    uint32_t num_dir_sectors;
    uint32_t num_fat_sectors;
    uint32_t first_dir_sector;
    uint32_t transaction_number;
    uint32_t mini_stream_cutoff;
    uint32_t first_minifat_sector;
    uint32_t num_minifat_sectors;
    uint32_t first_difat_sector;
    uint32_t num_difat_sectors;
    uint32_t first_difat[109];
} CBF_Header;

// Directory entry
typedef struct {
    char name[64];
    uint16_t name_length;
    uint8_t object_type;
    uint8_t color_flag;
    uint32_t left_sibling_id;
    uint32_t right_sibling_id;
    uint32_t child_id;
    char clsid[16];
    uint32_t state_bits;
    uint64_t creation_time;
    uint64_t modified_time;
    uint32_t start_sector;
    uint64_t stream_size;
} CBF_DirectoryEntry;

#pragma pack()

// Information needed to read CBF file
typedef struct {
    FILE* fp;
    int sector_size;
    int minisector_size;
    uint32_t ministream_start;
    uint32_t* fat;
    uint32_t* mini_fat;
    uint32_t* minisectors_chain;
} CBF_Context;

// Set file pointer to specified sector
void cbf_seek_sector(CBF_Context* ctx, long sector_num)
{
    int offset = (sector_num + 1) * ctx->sector_size;
    fseek(ctx->fp, offset, SEEK_SET);
}

void print_header_info(CBF_Header* header)
{
    printf("Compound Binary File version %d\n", header->major_version);
    printf("Sector size: %d\n", header->sector_size);
    printf("Minisector size: %d\n", header->mini_sector_size);
    printf("First directory sector: %d\n", header->first_dir_sector);
    printf("First mini-FAT sector: %d\n", header->first_minifat_sector);
    printf("First di-FAT sector: %d\n", header->first_difat_sector);
    printf("Number of FAT sectors: %d\n", header->num_fat_sectors);
    printf("Number of mini-FAT sectors: %d\n", header->num_minifat_sectors);
}

// Convert name to ASCII encoding
void convert_name(char* orig_name, int length, char* result)
{
    for(int i = 0; i < length; i += 2)
    {
        char c = orig_name[i];
        char conv_char = (c & 0x80) == 0 && c >= 0x20 ? orig_name[i] : '_';
        result[i / 2] = conv_char;
    }

    result[length / 2 - 1] = '\0';
}

// Get ministream that contains given minisector
uint32_t get_ministream_sector_for_idx(CBF_Context* ctx, uint32_t idx)
{
    int n_ms_in_sector = ctx->sector_size / MINIFAT_SECTOR_SIZE;
    int n_sectors_skip = idx / n_ms_in_sector;
    int ministream_sector = ctx->ministream_start;

    while(n_sectors_skip > 0)
    {
        ministream_sector = ctx->fat[ministream_sector];
        n_sectors_skip--;
    }

    return ministream_sector;
}

// Save conents of entry that stored in Mini FAT sectors
void dump_entry_from_minifat(CBF_Context* ctx, CBF_DirectoryEntry* entry, char* name)
{
    FILE* out_file = fopen(name, "wb");
    uint8_t buffer[MINIFAT_SECTOR_SIZE];

    // Find ministream containing contents of entry
    uint32_t next_ms_sector = get_ministream_sector_for_idx(ctx, entry->start_sector);
    cbf_seek_sector(ctx, next_ms_sector);

    // Read contents and write to output file
    int read_left = entry->stream_size;
    uint32_t next_minisector = entry->start_sector;
    int n_ms_in_sector = ctx->sector_size / MINIFAT_SECTOR_SIZE;

    while(read_left > 0)
    {
        int relative_ms = next_minisector % n_ms_in_sector;
        fseek(ctx->fp, relative_ms * MINIFAT_SECTOR_SIZE, SEEK_CUR);
        fread(&buffer, sizeof(uint8_t), MINIFAT_SECTOR_SIZE, ctx->fp);

        int n_write = MIN(MINIFAT_SECTOR_SIZE, read_left);
        fwrite(&buffer, sizeof(uint8_t), n_write, out_file);

        read_left -= MINIFAT_SECTOR_SIZE;
        next_minisector = ctx->mini_fat[next_minisector];

        if(next_minisector == ST_ENDOFCHAIN)
            break;

        uint32_t next_sector = get_ministream_sector_for_idx(ctx, next_minisector);
        cbf_seek_sector(ctx, next_sector);
    }

    fclose(out_file);
}

// Save contents of entry that stored in FAT sectors
void dump_entry_from_fat(CBF_Context* ctx, CBF_DirectoryEntry* entry, char* name)
{
    int read_left = entry->stream_size;
    uint32_t next_sector = entry->start_sector;

    uint8_t* buffer = (uint8_t*)malloc(ctx->sector_size);

    FILE* out_file = fopen(name, "wb");

    while(read_left > 0)
    {
        cbf_seek_sector(ctx, next_sector);
        fread(buffer, 1, ctx->sector_size, ctx->fp);

        int n_write = MIN(ctx->sector_size, read_left);
        fwrite(buffer, 1, n_write, out_file);

        next_sector = ctx->fat[next_sector];
        read_left -= ctx->sector_size;

        if(next_sector >= ST_MAXREG)
            break;
    }

    fclose(out_file);
    free(buffer);
}

// CBF Tests
void test_cbf(CBF_Context *ctx, CBF_Header* header)
{
    puts("\nContents:");

    int num_entries = ctx->sector_size / sizeof(CBF_DirectoryEntry);
    int current_sector = header->first_dir_sector;

    bool first_sector = true;

    do
    {
        if(!first_sector)
        {
            current_sector = ctx->fat[current_sector];
        }

        cbf_seek_sector(ctx, current_sector);

        for(int i = 0; i < num_entries; i++)
        {
            CBF_DirectoryEntry dir;
            fread(&dir, sizeof(dir), 1, ctx->fp);

            if(dir.object_type == ET_UNALLOCATED)
                break;

            char entry_name[dir.name_length >> 1];
            convert_name(&dir.name, dir.name_length, &entry_name);
            printf("Entry name: %s, start: %u size: %lu\n",
                   entry_name,
                   dir.start_sector,
                   dir.stream_size);

            if(dir.object_type == ET_ROOT) {
                ctx->ministream_start = dir.start_sector;
                continue;
            }

            if(dir.start_sector == ST_ENDOFCHAIN) {
                puts("Empty!");
                continue;
            }

            // Dump entry contents to disk
            long pos = ftell(ctx->fp);

            if(dir.stream_size >= header->mini_stream_cutoff)
            {
                dump_entry_from_fat(ctx, &dir, entry_name);
                puts("Dumpedfrom FAT!");
            }
            else
            {
                dump_entry_from_minifat(ctx, &dir, entry_name);
                puts("Dumped from mini FAT!");
            }

            fseek(ctx->fp, pos, SEEK_SET);
        }

        first_sector = false;
    }

    while(ctx->fat[current_sector] != ST_ENDOFCHAIN);
}

// Read all FAT and Mini FAT sectors
void read_allocation_tables(CBF_Context* ctx, CBF_Header* header)
{
    int num_entries = ctx->sector_size / sizeof(uint32_t);

    // Regular FAT
    int total_fat_sectors = header->num_fat_sectors * num_entries;

    ctx->fat = (uint32_t*)calloc(total_fat_sectors, sizeof(uint32_t));
    int sector_idx = 0;

    for(int i = 0; i < DIFAT_COUNT; i++)
    {
        if(header->first_difat[i] == ST_FREESECT)
            break;

        // Read FAT sector
        cbf_seek_sector(ctx, header->first_difat[i]);

        fread(ctx->fat + sector_idx, sizeof(uint32_t), num_entries, ctx->fp);
        sector_idx += num_entries;
    }

    // Mini FAT
    int total_minifat_entries = header->num_minifat_sectors * num_entries;
    ctx->mini_fat = (uint32_t*)calloc(total_minifat_entries, sizeof(uint32_t));

    int minifat_sectors_to_load = header->num_minifat_sectors;
    uint32_t next_sector = header->first_minifat_sector;
    sector_idx = 0;

    while(minifat_sectors_to_load > 0)
    {
        cbf_seek_sector(ctx, next_sector);

        int minfat_offset = sector_idx * num_entries;
        fread(ctx->mini_fat + minfat_offset, sizeof(uint32_t), num_entries, ctx->fp);
        sector_idx++;

        next_sector = ctx->fat[next_sector];
        if(next_sector == ST_ENDOFCHAIN)
            break;

        minifat_sectors_to_load--;
    }
}

void inspect_file(char* filename)
{
    printf("File: %s\n\n", filename);

    FILE* cbf_file = fopen(filename, "rb");
    fseek(cbf_file, 0, SEEK_SET);

    if(cbf_file == NULL)
    {
        puts("Error opening file!");
        return;
    }

    CBF_Header header;
    int n_read = fread(&header, sizeof(header), 1, cbf_file);

    bool correct = n_read == 1;
    correct &= header.signature == CBF_SIGNATURE;
    correct &= header.major_version == 3 || header.major_version == 4;

    if(correct)
    {
        CBF_Context cbf;
        cbf.fp = cbf_file;
        cbf.sector_size = 1 << header.sector_size;
        cbf.minisector_size = 1 << header.mini_sector_size;

        read_allocation_tables(&cbf, &header);
        print_header_info(&header);
        test_cbf(&cbf, &header);
    }
    else
    {
        puts("Invalid file specified!");
    }

    fclose(cbf_file);
}

int main(int argc, char** argv)
{
    puts("MS Compound File Binary Format Parser");

    if(argc > 1)
    {
        inspect_file(argv[1]);
    }
    else
    {
        puts("No file specified!");
    }

    return 0;
}
