#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#ifdef __linux__
#include <sys/prctl.h>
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
static const unsigned char magic[8]={'A','C','M','K','P','3',2,0};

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
                  const char *label,unsigned char *out,size_t n) {
    EVP_PKEY_CTX *c=EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF,NULL);
    size_t len=n;
    int ok=c && EVP_PKEY_derive_init(c)>0 &&
        EVP_PKEY_CTX_set_hkdf_md(c,EVP_sha512())>0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(c,salt,32)>0 &&
        EVP_PKEY_CTX_set1_hkdf_key(c,mk,64)>0 &&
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

static int crypt(int enc,const char *kp,const char *ip,const char *op) {
    size_t kn=0,inlen=0,n=0,total=0;
    unsigned char *mk=load(kp,&kn,64),*in=NULL,*buf=NULL,*k3=NULL;
    unsigned char ek[64]={0},ak[64]={0},seed[64]={0},check[TAG]={0};
    int ok=0;
    if(!mk || kn!=64) goto done;
    in=load(ip,&inlen,enc?LIMIT:HEADER+3u*LIMIT+TAG);
    if(!in) goto done;
    if(enc) {
        n=inlen;total=HEADER+3*n+TAG;
        buf=calloc(total,1);
        lock_buffer(buf,total);
        if(!buf) goto done;
        memcpy(buf,magic,8);
        if(RAND_bytes(buf+8,32)!=1) goto done;
    } else {
        if(inlen<HEADER+TAG || memcmp(in,magic,8) ||
            (inlen-HEADER-TAG)%3) goto done;
        n=(inlen-HEADER-TAG)/3;
        total=n;
        if(n>LIMIT) goto done;
        buf=calloc(n+1,1);
        lock_buffer(buf,n+1);
        if(!buf) goto done;
    }
    const unsigned char *salt=(enc?buf:in)+8;
    /* Both derived secrets are required mathematically to obtain K3.
       Keep the MAC key separate from the final encryption key. */
    /* Legacy HKDF labels retained for v2 ciphertext compatibility. */
    if(!derive(mk,salt,"ACKMP-3/512/v2/encryption-seed",seed,sizeof seed) ||
       !derive(mk,salt,"ACKMP-3/512/v2/authentication",ak,sizeof ak)) goto done;
    OPENSSL_cleanse(mk,kn+1); free(mk); mk=NULL;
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
        unsigned char *a=buf+HEADER,*b=a+n,*msg=b+n;
        if(n && (RAND_bytes(a,(int)n)!=1 || RAND_bytes(b,(int)n)!=1)) goto done;
        for(size_t i=0;i<n;i++) msg[i]=in[i]^a[i]^b[i]^k3[i];
        if(!mac(ak,buf,total-TAG,buf+total-TAG)) goto done;
    } else {
        const unsigned char *a=in+HEADER,*b=a+n,*msg=b+n;
        for(size_t i=0;i<n;i++) buf[i]=msg[i]^a[i]^b[i]^k3[i];
    }
    OPENSSL_cleanse(k3,n+1); free(k3); k3=NULL;
    OPENSSL_cleanse(ak,sizeof ak);
    ok=save(op,buf,total);
done:
    if(mk) {OPENSSL_cleanse(mk,kn+1);free(mk);}
    if(in) {OPENSSL_cleanse(in,inlen+1);free(in);}
    if(buf) {OPENSSL_cleanse(buf,enc?total:n+1);free(buf);}
    if(k3) {OPENSSL_cleanse(k3,n+1);free(k3);}
    OPENSSL_cleanse(seed,sizeof seed);OPENSSL_cleanse(ek,sizeof ek);OPENSSL_cleanse(ak,sizeof ak);
    OPENSSL_cleanse(check,sizeof check);
    return ok;
}

int main(int argc,char **argv) {
    protect_memory();
    int ok=0;
    if(argc==2 && !strcmp(argv[1],"selftest")) {
        ok=selftest(); puts(ok?"Threefish-512 KAT PASS":"Threefish-512 KAT FAIL"); return ok?0:1;
    }
    if(argc==3 && !strcmp(argv[1],"keygen")) {
        unsigned char key[64];
        ok=RAND_priv_bytes(key,sizeof key)==1 && save(argv[2],key,sizeof key);
        OPENSSL_cleanse(key,sizeof key);
    } else if(argc==5 && (!strcmp(argv[1],"encrypt") || !strcmp(argv[1],"decrypt"))) {
        ok=crypt(!strcmp(argv[1],"encrypt"),argv[2],argv[3],argv[4]);
    } else {
        fprintf(stderr,"AdaCrypt ACMKP-3/512 experimental v0.2\n"
          "Usage: %s keygen KEY\n       %s encrypt KEY INPUT OUTPUT\n"
          "       %s decrypt KEY INPUT OUTPUT\n",argv[0],argv[0],argv[0]);
        return 1;
    }
    if(!ok) fprintf(stderr,"Operation failed (invalid input/key/tag or output exists).\n");
    return ok?0:1;
}
