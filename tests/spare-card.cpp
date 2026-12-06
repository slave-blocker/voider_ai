// Build with c++ -std=c++17 -Iinclude tests/spare-card.cpp -lcrypto -o /tmp/spare-test.
// Exercises the production copy path on private regular files, never a block device.
#define main usb_main
#include "../src/voider_usb.cpp"
#undef main

static void expect_failure(const std::string&message,const std::function<void()>&run){
    try {run();} catch(const Failure&e){if(e.what()==message)return;throw;}
    throw std::runtime_error("expected "+message);
}

int main(){
    Media reader{"/dev/sdx","reader|8:1|15","reader",1048576};
    const std::string selected="DEVICE=/dev/sdx\nIDENTITY=reader|8:1|15\nTOKEN=held\nPURPOSE=spare\nBYTES=1048576\n";
    confirmed_selection(selected,reader,"held","spare");
    expect_failure("USB CONFIRMATION REQUIRED",[&]{confirmed_selection(selected,reader,"old","spare");});
    expect_failure("USB CONFIRMATION REQUIRED",[&]{confirmed_selection(selected,reader,"held","erase");});
    reader.identity="reader|8:1|16";
    expect_failure("USB CHANGED",[&]{confirmed_selection(selected,reader,"held","spare");});
    reader.identity="reader|8:1|15"; reader.bytes*=2;
    expect_failure("USB CHANGED",[&]{confirmed_selection(selected,reader,"held","spare");});
    WorkDir work("/tmp");
    Sector mbr{};
    mbr[440]=77;
    mbr[510]=0x55;
    mbr[511]=0xaa;
    std::array<PartitionRange,3> ranges={{{8,2048},{2056,2048},{4104,2051}}};
    for(size_t i=0;i<ranges.size();++i){
        auto*p=mbr.data()+446+16*i;
        p[4]=i==0?0x0c:0x83;
        for(int b=0;b<4;b++){
            p[8+b]=ranges[i].start>>(8*b);
            p[12+b]=ranges[i].sectors>>(8*b);
        }
    }
    const size_t bytes=clone_bytes(mbr,ranges);
    auto wrong=ranges;
    wrong[1].start++;
    expect_failure("SOURCE CARD INVALID",[&]{clone_bytes(mbr,wrong);});
    auto fourth=mbr;
    fourth[498]=0x83;
    expect_failure("SOURCE CARD INVALID",[&]{clone_bytes(fourth,ranges);});
    std::string image(bytes,'\0');
    for(size_t i=512;i<bytes;i++)image[i]=static_cast<char>((i*31+i/512)%251);
    std::memcpy(image.data(),mbr.data(),512);
    write_file(work.path+"/source",image+"unused source tail");
    const std::string output=work.path+"/spare";
    std::string initial(bytes+2048,'Z');
    initial.replace(initial.size()-512,8,"EFI PART");
    write_file(output,initial);
    DiskFile source(work.path+"/source",O_RDONLY,"source");
    DiskFile target(output,O_RDWR,"target");
    auto flush=[&]{require(fsync(target.fd)==0,"test sync");};
    int copies=0,verifications=0;
    auto progress=[&](const char*phase,int){
        if(std::string(phase)=="COPYING CARD")copies++;
        else if(std::string(phase)=="VERIFYING CARD")verifications++;
    };
    expect_failure("CARD TOO SMALL",[&]{copy_spare(source.fd,target.fd,mbr,bytes,bytes-512,progress,flush);});
    require(read_file(output)==initial,"undersized target modified");
    copy_spare(source.fd,target.fd,mbr,bytes,initial.size(),progress,flush);
    require(copies>=2&&verifications>=2,"both phases must report progress");
    require(read_file(output)==image+std::string(1536,'Z')+std::string(512,'\0'),"image / tail mismatch");

    // Another insertion must start a fresh copy. A damaged or interrupted body has no MBR.
    expect_failure("USB DISCONNECTED",[&]{
        copy_spare(source.fd,target.fd,mbr,bytes,initial.size(),[&](const char*,int pct){
            if(pct>0)throw Failure(24,"USB DISCONNECTED");
        },flush);
    });
    require(read_file(output).substr(0,512)==std::string(512,'\0'),"interrupted card has MBR");
    expect_failure("USB VERIFY FAILED",[&]{
        copy_spare(source.fd,target.fd,mbr,bytes,initial.size(),[&](const char*phase,int pct){
            if(std::string(phase)=="VERIFYING CARD"&&pct==0){
                char bad=1;disk_io(target.fd,&bad,1,4096,true);
            }
        },flush);
    });
    require(read_file(output).substr(0,512)==std::string(512,'\0'),"corrupt card has MBR");
    copy_spare(source.fd,target.fd,mbr,bytes,initial.size(),progress,flush);
    require(read_file(output).compare(0,bytes,image)==0,"retry differs");
    require(read_file(work.path+"/source")==image+"unused source tail","source modified");
    std::cout<<"PASS spare layout, exact copy, target capacity, stale GPT, disconnect, corruption and retry\n";
}
