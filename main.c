#define _XOPEN_SOURCE 700
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <limits.h>
#include <ctype.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/resource.h>
#ifdef __linux__
#include <sys/prctl.h>
#include <sys/sysmacros.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#include <pwd.h>
#endif

/* Best effort: disable dumps and prevent swapping where limits allow. */
static void protect_memory(void) {
    struct rlimit lim={0,0};
    if(setrlimit(RLIMIT_CORE,&lim)!=0)
        fprintf(stderr,"Warning: cannot disable core dumps.\n");
#ifdef __linux__
    if(prctl(PR_SET_DUMPABLE,0,0,0,0)!=0)
        fprintf(stderr,"Warning: cannot disable process dumps.\n");
#endif
    if(mlockall(MCL_CURRENT)!=0)
        fprintf(stderr,"Warning: memory locking unavailable; swap protection is not guaranteed.\n");
}

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#define LIMIT (16u*1024u*1024u)
#define HEADER 40u
#define TAG 64u
static void lock_buffer(void *p,size_t n) {
    if(p && mlock(p,n)!=0)
        fprintf(stderr,"Warning: sensitive buffer could not be locked.\n");
}
static const unsigned char magic[8]={'A','C','M','K','P','3',3,0};

static unsigned char *load(const char *path, size_t *n, size_t max) {
    FILE *f=fopen(path,"rb");
    unsigned char *p=NULL;
    long len;
    if (!f) return NULL;
    if (setvbuf(f,NULL,_IONBF,0)!=0) { fclose(f); return NULL; }
    if (fseek(f,0,SEEK_END) || (len=ftell(f))<0 ||
        (unsigned long)len>max || fseek(f,0,SEEK_SET)) goto done;
    *n=(size_t)len;
    p=malloc(*n+1);
    lock_buffer(p,*n+1);
    if (p && (fread(p,1,*n,f)!=*n || fgetc(f)!=EOF || ferror(f))) {
        OPENSSL_cleanse(p,*n+1); free(p); p=NULL;
    }
done:
    fclose(f); return p;
}

static int save(const char *path,const unsigned char *p,size_t n) {
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0600);
    if(fd<0) return 0;
    FILE *f=fdopen(fd,"wb");
    if(!f) {close(fd);unlink(path);return 0;}
    if(setvbuf(f,NULL,_IONBF,0)!=0) { fclose(f); unlink(path); return 0; }
    int ok=fwrite(p,1,n,f)==n;
    if(fclose(f)) ok=0;
    if(!ok) unlink(path);
    return ok;
}

static int derive(const unsigned char *mk,const unsigned char *salt,
                  const char *label,unsigned char *out,size_t n,size_t mklen) {
    EVP_PKEY_CTX *c=EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF,NULL);
    size_t len=n;
    int ok=c && EVP_PKEY_derive_init(c)>0 &&
        EVP_PKEY_CTX_set_hkdf_md(c,EVP_sha512())>0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(c,salt,32)>0 &&
        EVP_PKEY_CTX_set1_hkdf_key(c,mk,(int)mklen)>0 &&
        EVP_PKEY_CTX_add1_hkdf_info(c,(const unsigned char*)label,(int)strlen(label))>0 &&
        EVP_PKEY_derive(c,out,&len)>0 && len==n;
    EVP_PKEY_CTX_free(c);return ok;
}

/* Threefish-512, 72 rounds, little-endian words, zero tweak.
 * Counter mode under an independently derived per-message key. */
static uint64_t le64(const unsigned char *p) {
    uint64_t v=0;
    for(unsigned i=0;i<8;i++) v|=(uint64_t)p[i]<<(8*i);
    return v;
}
static void put64(unsigned char *p,uint64_t v) {
    for(unsigned i=0;i<8;i++) p[i]=(unsigned char)(v>>(8*i));
}
static uint64_t rotl(uint64_t x,unsigned n) {
    return (x<<n)|(x>>(64-n));
}
static void threefish(const unsigned char key[64],
                      const unsigned char input[64],unsigned char out[64]) {
    static const unsigned R[8][4]={
        {46,36,19,37},{33,27,14,42},{17,49,36,39},{44,9,54,56},
        {39,30,34,24},{13,50,10,17},{25,29,39,43},{8,35,56,22}};
    static const unsigned P[8]={2,1,4,7,6,5,0,3};
    uint64_t k[9],x[8],y[8];
    k[8]=UINT64_C(0x1BD11BDAA9FC1A22);
    for(unsigned i=0;i<8;i++) {
        k[i]=le64(key+8*i); k[8]^=k[i]; x[i]=le64(input+8*i);
    }
    for(unsigned d=0;d<=72;d++) {
        if(d%4==0) {
            unsigned q=d/4;
            for(unsigned i=0;i<8;i++) x[i]+=k[(q+i)%9];
            x[7]+=q; /* tweak words are zero */
        }
        if(d==72) break;
        for(unsigned j=0;j<4;j++) {
            x[2*j]+=x[2*j+1];
            x[2*j+1]=rotl(x[2*j+1],R[d%8][j])^x[2*j];
        }
        for(unsigned i=0;i<8;i++) y[i]=x[P[i]];
        memcpy(x,y,sizeof x);
    }
    for(unsigned i=0;i<8;i++) put64(out+8*i,x[i]);
    OPENSSL_cleanse(k,sizeof k); OPENSSL_cleanse(x,sizeof x);
    OPENSSL_cleanse(y,sizeof y);
}
static int stream(const unsigned char *key,unsigned char *out,size_t n) {
    unsigned char counter[64]={0},block[64];
    uint64_t j=0;
    for(size_t i=0;i<n;) {
        put64(counter,j++);
        threefish(key,counter,block);
        size_t count=n-i<64?n-i:64;
        memcpy(out+i,block,count); i+=count;
    }
    OPENSSL_cleanse(block,sizeof block);
    return 1;
}
static int selftest(void) {
    static const unsigned char expected[64]={
      0xb1,0xa2,0xbb,0xc6,0xef,0x60,0x25,0xbc,0x40,0xeb,0x38,0x22,0x16,0x1f,0x36,0xe3,
      0x75,0xd1,0xbb,0x0a,0xee,0x31,0x86,0xfb,0xd1,0x9e,0x47,0xc5,0xd4,0x79,0x94,0x7b,
      0x7b,0xc2,0xf8,0x58,0x6e,0x35,0xf0,0xcf,0xf7,0xe7,0xf0,0x30,0x84,0xb0,0xb7,0xb1,
      0xf1,0xab,0x39,0x61,0xa5,0x80,0xa3,0xe9,0x7e,0xb4,0x1e,0xa1,0x4a,0x6d,0x7b,0xbe};
    unsigned char zero[64]={0},out[64];
    threefish(zero,zero,out);
    return CRYPTO_memcmp(out,expected,64)==0;
}

static int mac(const unsigned char *key,const unsigned char *data,size_t n,unsigned char *out) {
    unsigned int len=0;
    return HMAC(EVP_sha512(),key,64,data,n,out,&len)!=NULL && len==TAG;
}


/* ASK-0 is a raw 512-byte authenticated record, not a filesystem.
 * For safety, raw device initialization is restricted to an unmounted
 * removable USB partition prepared by the user. Image files are also supported. */
static int name_ok(const char *s) {
    size_t n=strlen(s);
    if(!n || n>64) return 0;
    for(size_t i=0;i<n;i++) if(!((s[i]>='a'&&s[i]<='z') ||
       (s[i]>='A'&&s[i]<='Z') || (s[i]>='0'&&s[i]<='9') || s[i]=='_' || s[i]=='-')) return 0;
    return 1;
}
static int private_dir(const char *p,int create) {
    struct stat st;
    if(create && mkdir(p,0700)<0 && errno!=EEXIST) return 0;
    return lstat(p,&st)==0 && S_ISDIR(st.st_mode) && st.st_uid==getuid() && !(st.st_mode&077);
}
static int profile(char *out,size_t cap,const char *name,int create) {
    const char *home=getenv("HOME");
    char base[PATH_MAX],keys[PATH_MAX];
    if(!home || home[0]!='/' || !name_ok(name)) return 0;
    int a=snprintf(base,sizeof base,"%s/.adacrypt",home);
    int b=snprintf(keys,sizeof keys,"%s/keys",base);
    int c=snprintf(out,cap,"%s/%s",keys,name);
    if(a<0 || (size_t)a>=sizeof base || b<0 || (size_t)b>=sizeof keys || c<0 || (size_t)c>=cap) return 0;
    if(!private_dir(base,create) || !private_dir(keys,create)) return 0;
    if(create && mkdir(out,0700)!=0) return 0;
    return private_dir(out,0);
}
static const char *local_names[3]={"K1.lsk","K2.psk","K4.uk"};
static int keypath(char *p,size_t n,const char *dir,unsigned i) {
    int z=snprintf(p,n,"%s/%s",dir,local_names[i]);
    return z>=0 && (size_t)z<n;
}
static int local_key(const char *dir,unsigned i,unsigned char out[64]) {
    char p[PATH_MAX]; struct stat st;
    if(!keypath(p,sizeof p,dir,i)) return 0;
    int fd=open(p,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0) return 0;
    int ok=fstat(fd,&st)==0 && S_ISREG(st.st_mode) && st.st_uid==getuid() &&
        !(st.st_mode&077) && st.st_size==64 && read(fd,out,64)==64;
    close(fd); return ok;
}
static int keygen(const char *name) {
    char dir[PATH_MAX],p[PATH_MAX]; unsigned char key[64]; unsigned i=0;
    if(!profile(dir,sizeof dir,name,1)) return 0;
    for(;i<3;i++) {
        if(!keypath(p,sizeof p,dir,i) || RAND_priv_bytes(key,64)!=1 || !save(p,key,64)) break;
    }
    OPENSSL_cleanse(key,sizeof key);
    if(i==3) return 1;
    while(i) { if(keypath(p,sizeof p,dir,--i)) unlink(p); }
    rmdir(dir); return 0;
}

/* Delete only the three known local key files, never recursively delete. */
static int keydelete(const char *name) {
    char dir[PATH_MAX],answer[128];
    struct stat st;
    int fd=-1,ok=0;
    if(!profile(dir,sizeof dir,name,0)) return 0;
    fd=open(dir,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0) return 0;
    if(fstat(fd,&st)!=0 || st.st_uid!=getuid() || (st.st_mode&077)) goto done;
    for(unsigned i=0;i<3;i++) {
        if(fstatat(fd,local_names[i],&st,AT_SYMLINK_NOFOLLOW)!=0) {
            if(errno==ENOENT) continue;
            goto done;
        }
        if(!S_ISREG(st.st_mode) || st.st_uid!=getuid()) goto done;
    }
    fprintf(stderr,"WARNING: deleting profile '%s' (K1, K2, K4) may permanently prevent decryption.\n"
                   "The USB token and ciphertext files will not be modified.\n"
                   "Type the exact profile name to confirm: ",name);
    if(!isatty(STDIN_FILENO) || !fgets(answer,sizeof answer,stdin) ||
       !strchr(answer,'\n')) goto done;
    answer[strcspn(answer,"\r\n")]=0;
    if(strcmp(answer,name)) goto done;
    ok=1;
    for(unsigned i=0;i<3;i++) {
        if(unlinkat(fd,local_names[i],0)!=0 && errno!=ENOENT) {
            perror(local_names[i]);ok=0;
        }
    }
    if(fsync(fd)!=0) {perror("Profile sync");ok=0;}
    if(ok && rmdir(dir)!=0) {
        if(errno==ENOTEMPTY || errno==EEXIST)
            fprintf(stderr,"Profile directory retained because it contains other files.\n");
        else {perror("Profile directory");ok=0;}
    }
    if(ok) puts("Local keys deleted. Secure physical erasure is not guaranteed.");
done:
    close(fd);
    return ok;
}

static const unsigned char token_magic[8]={'A','S','K','0',1,0,0,0};
/* AES-256-GCM protects K3 at rest, independently of the Threefish ADC cipher.
 * Record: magic 8, nonce 12, encrypted K3 64, tag 16, random padding 412.
 * K4 is 64 bytes; HKDF derives the 32-byte AES key. */
static int token_codec(int enc,const unsigned char uk[64],unsigned char rec[512],unsigned char k3[64]) {
    unsigned char key[32],salt[32]={0};
    EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();
    unsigned char tail[16];
    int z=0,w=0,ok=0;
    if(!c || !derive(uk,salt,"ACMKP-3/512/ASK-0/v1",key,32,64)) goto done;
    if(enc) {
        if(RAND_bytes(rec,512)!=1) goto done;
        memcpy(rec,token_magic,8);
        if(EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,key,rec+8)!=1 ||
           EVP_EncryptUpdate(c,NULL,&z,rec,20)!=1 ||
           EVP_EncryptUpdate(c,rec+20,&z,k3,64)!=1 || z!=64 ||
           EVP_EncryptFinal_ex(c,tail,&w)!=1 || w!=0 ||
           EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,rec+84)!=1) goto done;
    } else {
        if(memcmp(rec,token_magic,8) ||
           EVP_DecryptInit_ex(c,EVP_aes_256_gcm(),NULL,key,rec+8)!=1 ||
           EVP_DecryptUpdate(c,NULL,&z,rec,20)!=1 ||
           EVP_DecryptUpdate(c,k3,&z,rec+20,64)!=1 || z!=64 ||
           EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,16,rec+84)!=1 ||
           EVP_DecryptFinal_ex(c,tail,&w)!=1 || w!=0) goto done;
    }
    ok=1;
done:
    EVP_CIPHER_CTX_free(c); OPENSSL_cleanse(key,sizeof key);
    if(!ok && !enc) OPENSSL_cleanse(k3,64);
    return ok;
}
static int read_token(const char *path,unsigned char rec[512]) {
    struct stat st;
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0) return 0;
    int ok=fstat(fd,&st)==0 && (S_ISBLK(st.st_mode)||S_ISREG(st.st_mode)) &&
           read(fd,rec,512)==512;
    close(fd); return ok;
}
/* Do not overwrite any existing regular file or arbitrary block device.
 * The raw record can be written to a dedicated USB partition by an administrator. */
static int token_init(const char *name,const char *path) {
    char dir[PATH_MAX]; unsigned char uk[64]={0},k3[64]={0},rec[512];
    int ok=profile(dir,sizeof dir,name,0) && local_key(dir,2,uk) &&
        RAND_priv_bytes(k3,64)==1 && token_codec(1,uk,rec,k3) && save(path,rec,sizeof rec);
    OPENSSL_cleanse(uk,sizeof uk); OPENSSL_cleanse(k3,sizeof k3);
    OPENSSL_cleanse(rec,sizeof rec); return ok;
}

#ifdef __linux__
/* Only a USB-backed partition, never an entire disk. O_EXCL rejects
 * mounted/in-use block devices. No temporary file is created. */
static int token_install(const char *name,const char *path) {
    unsigned char rec[512]={0},verify[512]={0},uk[64]={0},k3[64]={0};
    char dir[PATH_MAX],sys[PATH_MAX],resolved[PATH_MAX],answer[PATH_MAX];
    struct stat st,opened;
    int fd=-1,ok=0,sector=0;
    const char *sudo_uid=getenv("SUDO_UID");
    char *end=NULL;
    if(getuid()!=0 || !sudo_uid || !*sudo_uid || !name_ok(name)) {
        fprintf(stderr,"Run token install using sudo from your normal account.\n"); goto done;
    }
    errno=0;
    unsigned long id=strtoul(sudo_uid,&end,10);
    if(errno || *end || !id || (unsigned long)(uid_t)id!=id) goto done;
    struct passwd *pw=getpwuid((uid_t)id);
    if(!pw || !pw->pw_dir || pw->pw_dir[0]!='/') goto done;
    /* Read profile as the invoking user, not as root. */
    if(seteuid((uid_t)id)!=0) goto done;
    int z=snprintf(dir,sizeof dir,"%s/.adacrypt/keys/%s",pw->pw_dir,name);
    int valid=0;
    if(z>=0 && (size_t)z<sizeof dir && lstat(dir,&st)==0 &&
       S_ISDIR(st.st_mode) && st.st_uid==(uid_t)id && !(st.st_mode&077)) {
        char kp[PATH_MAX];
        if(keypath(kp,sizeof kp,dir,2)) {
            int kfd=open(kp,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
            if(kfd>=0) {
                valid=fstat(kfd,&st)==0 && S_ISREG(st.st_mode) &&
                      st.st_uid==(uid_t)id && !(st.st_mode&077) &&
                      st.st_size==64 && read(kfd,uk,64)==64;
                close(kfd);
            }
        }
    }
    if(seteuid(0)!=0 || !valid) goto done;
    if(strncmp(path,"/dev/",5) || lstat(path,&st)!=0 || !S_ISBLK(st.st_mode)) goto done;
    z=snprintf(sys,sizeof sys,"/sys/dev/block/%u:%u",major(st.st_rdev),minor(st.st_rdev));
    if(z<0 || (size_t)z>=sizeof sys || !realpath(sys,resolved)) goto done;
    /* USB transport is represented by a usbN ancestor in Linux sysfs. */
    int usb=0;
    for(const char *p=resolved;(p=strstr(p,"/usb"))!=NULL;p+=4) {
        const char *q=p+4;
        if(*q<'0'||*q>'9') continue;
        while(*q>='0'&&*q<='9') q++;
        if(*q=='/') {usb=1;break;}
    }
    z=snprintf(sys,sizeof sys,"%s/partition",resolved);
    if(!usb || z<0 || (size_t)z>=sizeof sys || access(sys,F_OK)!=0) {
        fprintf(stderr,"Refusing: target must be a USB partition, not a whole disk.\n"); goto done;
    }
    fprintf(stderr,"WARNING: %s will have its first sector overwritten. Existing data may become inaccessible.\n"
                   "Type the exact device path to confirm: ",path);
    if(!isatty(STDIN_FILENO) || !fgets(answer,sizeof answer,stdin) ||
       !strchr(answer,'\n')) goto done;
    answer[strcspn(answer,"\r\n")]=0;
    if(strcmp(answer,path)) goto done;
    fd=open(path,O_RDWR|O_EXCL|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0) {perror("Cannot exclusively open USB partition");goto done;}
    if(fstat(fd,&opened)!=0 || !S_ISBLK(opened.st_mode) || opened.st_rdev!=st.st_rdev ||
       ioctl(fd,BLKSSZGET,&sector)!=0 || sector!=512) {
        fprintf(stderr,"Refusing: device changed or logical sector is not 512 bytes.\n");goto done;
    }
    if(pread(fd,verify,512,0)!=512) goto done;
    if(!memcmp(verify,token_magic,8)) {
        fprintf(stderr,"Refusing to overwrite an existing ASK-0 token.\n");goto done;
    }
    if(RAND_priv_bytes(k3,64)!=1 || !token_codec(1,uk,rec,k3)) goto done;
    if(pwrite(fd,rec,512,0)!=512 || fsync(fd)!=0 ||
       pread(fd,verify,512,0)!=512 || CRYPTO_memcmp(rec,verify,512)) {
        fprintf(stderr,"Write/verification failed; partition may have been modified.\n");goto done;
    }
    ok=1;
done:
    if(fd>=0) close(fd);
    OPENSSL_cleanse(rec,sizeof rec); OPENSSL_cleanse(verify,sizeof verify);
    OPENSSL_cleanse(uk,sizeof uk); OPENSSL_cleanse(k3,sizeof k3);
    if(ok) puts("ASK-0 installed and verified. No temporary image file created.");
    return ok;
}
#else
static int token_install(const char *name,const char *path) {
    (void)name;(void)path;
    fprintf(stderr,"Raw USB installation is supported only on Linux.\n");
    return 0;
}
#endif

static int assemble(const char *name,const char *path,unsigned char mk[64]) {
    char dir[PATH_MAX]; unsigned char secrets[192]={0},uk[64]={0},rec[512],salt[32]={0};
    int ok=profile(dir,sizeof dir,name,0) && local_key(dir,0,secrets) &&
        local_key(dir,1,secrets+64) && local_key(dir,2,uk) &&
        read_token(path,rec) && token_codec(0,uk,rec,secrets+128) &&
        derive(secrets,salt,"ACMKP-3/512/KMP-3/v1/AMK",mk,64,192);
    OPENSSL_cleanse(secrets,sizeof secrets); OPENSSL_cleanse(uk,sizeof uk);
    OPENSSL_cleanse(rec,sizeof rec); return ok;
}

static int crypt(int enc,const char *name,const char *token,const char *ip,const char *op) {
    size_t inlen=0,n=0,total=0;
    unsigned char mk[64]={0},*in=NULL,*buf=NULL,*k3=NULL;
    unsigned char ek[64]={0},ak[64]={0},seed[64]={0},check[TAG]={0};
    int ok=0;
    if(!assemble(name,token,mk)) goto done;
    in=load(ip,&inlen,enc?LIMIT:HEADER+LIMIT+TAG);
    if(!in) goto done;
    if(enc) {
        n=inlen;total=HEADER+n+TAG;
        buf=calloc(total,1);
        lock_buffer(buf,total);
        if(!buf) goto done;
        memcpy(buf,magic,8);
        if(RAND_bytes(buf+8,32)!=1) goto done;
    } else {
        if(inlen<HEADER+TAG || memcmp(in,magic,8)) goto done;
        n=inlen-HEADER-TAG;
        total=n;
        if(n>LIMIT) goto done;
        buf=calloc(n+1,1);
        lock_buffer(buf,n+1);
        if(!buf) goto done;
    }
    const unsigned char *salt=(enc?buf:in)+8;
    /* Both derived secrets are required mathematically to obtain K3.
       Keep the MAC key separate from the final encryption key. */
    if(!derive(mk,salt,"ACMKP-3/512/v3/encryption-seed",seed,sizeof seed,64) ||
       !derive(mk,salt,"ACMKP-3/512/v3/authentication",ak,sizeof ak,64)) goto done;
    OPENSSL_cleanse(mk,sizeof mk);
    unsigned int eklen=0;
    if(!HMAC(EVP_sha512(),ak,64,seed,sizeof seed,ek,&eklen) || eklen!=64) goto done;
    OPENSSL_cleanse(seed,sizeof seed);
    if(!enc && (!mac(ak,in,inlen-TAG,check) ||
                CRYPTO_memcmp(check,in+inlen-TAG,TAG))) goto done;
    k3=calloc(n+1,1);
    lock_buffer(k3,n+1);
    if(!k3 || !stream(ek,k3,n)) goto done;
    OPENSSL_cleanse(ek,sizeof ek);
    if(enc) {
        unsigned char *msg=buf+HEADER;
        for(size_t i=0;i<n;i++) msg[i]=in[i]^k3[i];
        if(!mac(ak,buf,total-TAG,buf+total-TAG)) goto done;
    } else {
        const unsigned char *msg=in+HEADER;
        for(size_t i=0;i<n;i++) buf[i]=msg[i]^k3[i];
    }
    OPENSSL_cleanse(k3,n+1); free(k3); k3=NULL;
    OPENSSL_cleanse(ak,sizeof ak);
    ok=save(op,buf,total);
done:
    OPENSSL_cleanse(mk,sizeof mk);
    if(in) {OPENSSL_cleanse(in,inlen+1);free(in);}
    if(buf) {OPENSSL_cleanse(buf,enc?total:n+1);free(buf);}
    if(k3) {OPENSSL_cleanse(k3,n+1);free(k3);}
    OPENSSL_cleanse(seed,sizeof seed);OPENSSL_cleanse(ek,sizeof ek);OPENSSL_cleanse(ak,sizeof ak);
    OPENSSL_cleanse(check,sizeof check);
    return ok;
}

int main(int argc,char **argv) {
    protect_memory(); umask(077);
    int ok=0;
    char path[PATH_MAX];
    if(argc==2 && !strcmp(argv[1],"selftest")) {
        ok=selftest(); puts(ok?"Threefish-512 KAT PASS":"Threefish-512 KAT FAIL"); return ok?0:1;
    }
    if(argc==3 && !strcmp(argv[1],"keygen")) {
        ok=keygen(argv[2]);
        if(ok) puts("Local K1, K2, K4 generated. Next: token init NAME IMAGE");
    } else if(argc==3 && !strcmp(argv[1],"keydelete")) {
        ok=keydelete(argv[2]);
    } else if(argc==5 && !strcmp(argv[1],"token") && !strcmp(argv[2],"init")) {
        ok=token_init(argv[3],argv[4]);
    } else if(argc==5 && !strcmp(argv[1],"token") && !strcmp(argv[2],"install")) {
        ok=token_install(argv[3],argv[4]);
    } else if((argc==5 || argc==6) && (!strcmp(argv[1],"encrypt") || !strcmp(argv[1],"decrypt"))) {
        const char *token=argc==6?argv[5]:path;
        if(argc==5) {
            fprintf(stderr,"K3 storage (ASK-0 image or raw partition): ");
            if(!fgets(path,sizeof path,stdin) || !strchr(path,'\n')) return 1;
            path[strcspn(path,"\r\n")]=0;
            if(!*path) return 1;
        }
        ok=crypt(!strcmp(argv[1],"encrypt"),argv[2],token,argv[3],argv[4]);
    } else {
        fprintf(stderr,"AdaCrypt ACMKP-3/512 experimental v0.3\n"
          "Usage: %s keygen NAME\n       %s keydelete NAME\n       %s token init NAME IMAGE\n"
          "       sudo %s token install NAME /dev/sdX1\n"
          "       %s encrypt NAME INPUT OUTPUT [TOKEN]\n       %s decrypt NAME INPUT OUTPUT [TOKEN]\n",
          argv[0],argv[0],argv[0],argv[0],argv[0],argv[0]);
        return 1;
    }
    if(!ok) fprintf(stderr,"Operation failed (invalid profile/token/input/tag or output exists).\n");
    return ok?0:1;
}
