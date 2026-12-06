#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#define LIMIT (16u*1024u*1024u)
#define HEADER 40u
#define TAG 64u
static const unsigned char magic[8]={'A','C','M','K','P','3',1,0};

static unsigned char *load(const char *path, size_t *n, size_t max) {
    FILE *f=fopen(path,"rb");
    unsigned char *p=NULL;
    long len;
    if (!f) return NULL;
    if (fseek(f,0,SEEK_END) || (len=ftell(f))<0 ||
        (unsigned long)len>max || fseek(f,0,SEEK_SET)) goto done;
    *n=(size_t)len;
    p=malloc(*n+1);
    if (p && (fread(p,1,*n,f)!=*n || fgetc(f)!=EOF || ferror(f))) {
        free(p); p=NULL;
    }
done:
    fclose(f); return p;
}

static int save(const char *path,const unsigned char *p,size_t n) {
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0600);
    if(fd<0) return 0;
    FILE *f=fdopen(fd,"wb");
    if(!f) {close(fd);unlink(path);return 0;}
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

/* K3 is a ChaCha20 stream under a fresh per-message derived key.
   The 16-byte OpenSSL IV is zero: safe only with unique derived keys. */
static int stream(const unsigned char *key,unsigned char *out,size_t n) {
    EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();
    unsigned char iv[16]={0}, zeros[4096]={0}, tail[16];
    int written=0;
    int ok=c && EVP_EncryptInit_ex(c,EVP_chacha20(),NULL,key,iv)>0;
    for(size_t i=0;ok && i<n;) {
        int chunk=(int)((n-i)>sizeof zeros?sizeof zeros:n-i);
        ok=EVP_EncryptUpdate(c,out+i,&written,zeros,chunk)>0 && written==chunk;
        i+=(size_t)chunk;
    }
    if(ok) ok=EVP_EncryptFinal_ex(c,tail,&written)>0 && written==0;
    EVP_CIPHER_CTX_free(c);return ok;
}

static int mac(const unsigned char *key,const unsigned char *data,size_t n,unsigned char *out) {
    unsigned int len=0;
    return HMAC(EVP_sha512(),key,64,data,n,out,&len)!=NULL && len==TAG;
}

static int crypt(int enc,const char *kp,const char *ip,const char *op) {
    size_t kn=0,inlen=0,n=0,total=0;
    unsigned char *mk=load(kp,&kn,64),*in=NULL,*buf=NULL,*k3=NULL;
    unsigned char ek[32]={0},ak[64]={0},check[TAG]={0};
    int ok=0;
    if(!mk || kn!=64) goto done;
    in=load(ip,&inlen,enc?LIMIT:HEADER+3u*LIMIT+TAG);
    if(!in) goto done;
    if(enc) {
        n=inlen;total=HEADER+3*n+TAG;
        buf=malloc(total);
        if(!buf) goto done;
        memcpy(buf,magic,8);
        if(RAND_bytes(buf+8,32)!=1) goto done;
    } else {
        if(inlen<HEADER+TAG || memcmp(in,magic,8) ||
            (inlen-HEADER-TAG)%3) goto done;
        n=(inlen-HEADER-TAG)/3;
        total=n;
        if(n>LIMIT) goto done;
        buf=malloc(n+1);
        if(!buf) goto done;
    }
    const unsigned char *salt=(enc?buf:in)+8;
    if(!derive(mk,salt,"ACKMP-3/512/v1/encryption",ek,sizeof ek) ||
       !derive(mk,salt,"ACKMP-3/512/v1/authentication",ak,sizeof ak)) goto done;
    if(!enc && (!mac(ak,in,inlen-TAG,check) ||
                CRYPTO_memcmp(check,in+inlen-TAG,TAG))) goto done;
    k3=malloc(n+1);
    if(!k3 || !stream(ek,k3,n)) goto done;
    if(enc) {
        unsigned char *a=buf+HEADER,*b=a+n,*msg=b+n;
        if(n && (RAND_bytes(a,(int)n)!=1 || RAND_bytes(b,(int)n)!=1)) goto done;
        for(size_t i=0;i<n;i++) msg[i]=in[i]^a[i]^b[i]^k3[i];
        if(!mac(ak,buf,total-TAG,buf+total-TAG)) goto done;
    } else {
        const unsigned char *a=in+HEADER,*b=a+n,*msg=b+n;
        for(size_t i=0;i<n;i++) buf[i]=msg[i]^a[i]^b[i]^k3[i];
    }
    ok=save(op,buf,total);
done:
    if(mk) {OPENSSL_cleanse(mk,kn);free(mk);}
    if(in) {OPENSSL_cleanse(in,inlen);free(in);}
    if(buf) {OPENSSL_cleanse(buf,total);free(buf);}
    if(k3) {OPENSSL_cleanse(k3,n);free(k3);}
    OPENSSL_cleanse(ek,sizeof ek);OPENSSL_cleanse(ak,sizeof ak);
    OPENSSL_cleanse(check,sizeof check);
    return ok;
}

int main(int argc,char **argv) {
    int ok=0;
    if(argc==3 && !strcmp(argv[1],"keygen")) {
        unsigned char key[64];
        ok=RAND_priv_bytes(key,sizeof key)==1 && save(argv[2],key,sizeof key);
        OPENSSL_cleanse(key,sizeof key);
    } else if(argc==5 && (!strcmp(argv[1],"encrypt") || !strcmp(argv[1],"decrypt"))) {
        ok=crypt(!strcmp(argv[1],"encrypt"),argv[2],argv[3],argv[4]);
    } else {
        fprintf(stderr,"AdaCrypt ACKMP-3/512 experimental v0.1\n"
          "Usage: %s keygen KEY\n       %s encrypt KEY INPUT OUTPUT\n"
          "       %s decrypt KEY INPUT OUTPUT\n",argv[0],argv[0],argv[0]);
        return 1;
    }
    if(!ok) fprintf(stderr,"Operation failed (invalid input/key/tag or output exists).\n");
    return ok?0:1;
}
