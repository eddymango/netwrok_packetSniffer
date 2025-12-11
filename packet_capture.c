#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <sys/socket.h>

#include <netinet/ip6.h> //iv v6를 위함

// 필터링 조건 구조체
typedef struct {
    char application_layer[10]; // "http" or "dns"
    int port;
    char ip_address[16]; // IPv4 주소
} Filter;

#define COLOR_RESET "\033[0m"     // 기본 색상으로 리셋
#define COLOR_RED "\033[31m"      // 빨간색
#define COLOR_GREEN "\033[32m"    // 초록색
#define COLOR_YELLOW "\033[33m"   // 노란색
#define COLOR_BLUE "\033[34m"     // 파란색
#define COLOR_MAGENTA "\033[35m"  // 핑크색(자주색)
#define COLOR_CYAN "\033[36m"     // 청록색
#define COLOR_WHITE "\033[37m"    // 흰색

//함수 단위로 역할을 세분화 하여 디버깅에 유리하게 설계
void ProcessPacketIPv4(unsigned char* buffer, int size, Filter filter);// IPv4 패킷을 처리하고 필터링 조건에 맞는 정보를 출력
void ProcessPacketIPv6(unsigned char* buffer, int size, Filter filter);// IPv6 패킷을 처리하고 필터링 조건에 맞는 정보를 출력
void print_ip_header(unsigned char* Buffer, int Size);// IPv4 헤더 정보를 파싱하고 출력
void print_ip6_header(unsigned char* Buffer, int Size);// IPv6 헤더 정보를 파싱하고 출력
void print_udp_header(unsigned char* Buffer, int Size);// UDP 헤더 정보를 파싱하고 출력
void print_dns_header(unsigned char* Buffer, int Size);// DNS 헤더 정보를 파싱하고 출력
void print_dns_payload(unsigned char* Buffer, int Size);// DNS 페이로드(헤더 이후 데이터) 정보를 파싱하고 출력
void print_http_header(unsigned char* Buffer, int Size);// HTTP 헤더 및 데이터를 파싱하고 출력
void print_tcp_header(unsigned char* Buffer, int Size);// TCP 헤더 정보를 파싱하고 출력
void print_dns_section(const char* section_name, unsigned char** reader, int section_count, unsigned char* buffer); //DNS 응답 메시지에서 정보를 정리해 구분하고 출력
unsigned char* read_compressed_domain_name(unsigned char* reader, unsigned char* buffer, char* result);

int sock_raw;
struct sockaddr_in source, dest;

// 사용자 입력을 기반으로 필터 조건을 설정하는 함수
Filter get_filter() {
    Filter filter;
    printf("Enter application layer to filter (http/dns): ");
    scanf("%s", filter.application_layer);
    printf("Enter port number to filter (0 for no filter): ");
    scanf("%d", &filter.port);
    printf("Enter IP address to filter (0 for no filter): ");
    scanf("%s", filter.ip_address);
    return filter;
}

// IP 주소 필터링 함수
int match_ip(const char* filter_ip, const char* packet_ip) {
    return (strcmp(filter_ip, "0") == 0 || strcmp(filter_ip, packet_ip) == 0);
}


/*
main 함수
주요 기능
1. 소켓 생성
2, 필터 조건 입력
3. 패킷 수신
4. 페킷 출력
5. 프로그램 종료 (q,Q 입력되면 종료)


DNS 패킷 데이터 처리 흐름
1. 버퍼 데이터: Raw 소켓으로 패킷을 수신하여 저장.
2. 이더넷 헤더 추출: 첫 14바이트를 ethhdr 구조체로 캐스팅. - 14바이트 고정
3. IP 헤더 추출: 14바이트 이후 데이터를 iphdr 구조체로 캐스팅. @버퍼 시작 주소 + 14바이트(이더넷 헤더) = IP헤더 시작 주소
4. UDP 헤더 추출: IP 헤더 길이를 계산하여 그 뒤를 udphdr 구조체로 캐스팅. @버퍼 시작 주소 + 14바이트(이더넷 헤더) + IP->ihl*4 (IP헤더 길이*4)= UDP헤더 시작 주소
5. DNS 데이터 추출: UDP 헤더 길이를 더해 바이트 단위로 접근. @UDP 헤더 시작주소 + UDP 헤더 크기(sizeof(struct udphdr)) = DNS 헤더 시작주소
@DNS는 구조체 사용하지 않고 바이트 단위로 데이터 처리

*/
int main() {
    int saddr_size, data_size;
    struct sockaddr saddr;
    unsigned char* buffer = (unsigned char*)malloc(65536); // 패킷 저장 버퍼

    printf("q/Q를 입력하면 프로그램을 종료합니다.\n");

    // 필터 조건 설정
    Filter filter = get_filter();

    // RAW 소켓 생성
    // htons(ETH_P_ALL) 옵션을 통해 모든 이더넷 패킷 캡처
    sock_raw = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)); // 패킷 수신
    if (sock_raw < 0) {
        perror("Socket Error");
        return 1;
    }

    // 비차단 입력 설정
    fd_set readfds;
    struct timeval timeout;

    while (1) {
        // 키보드 입력 감지 설정
        FD_ZERO(&readfds);
        FD_SET(STDIN_FILENO, &readfds); // 표준 입력 추가
        timeout.tv_sec = 0;
        timeout.tv_usec = 100000; // 0.1초 대기

        // select로 입력 감지
        int activity = select(STDIN_FILENO + 1, &readfds, NULL, NULL, &timeout);

        // 입력이 감지되면
        if (activity > 0 && FD_ISSET(STDIN_FILENO, &readfds)) {
            char c = getchar();
            if (c == 'q' || c == 'Q') { // 'q' 입력 시 종료
                printf("\nExiting...\n");
                break;
            }
        }

        // 패킷 수신
        saddr_size = sizeof(saddr);
        //recvfrom을 통해 패킷 buffer에 저장
        //수신된 패킷 데이터는 연속적인 바이트 배열 형태로 저장됨 
        //헤더 구조체는 필드 순서에 따라 고정된 크기와 메모리 배치 -> 해당 위치의 포인터를 구조체로 캐스팅하면 구조체의 필드를 통해 데이터 쉽게 접근 가능 
        data_size = recvfrom(sock_raw, buffer, 65536, 0, &saddr, (socklen_t*)&saddr_size);
        if (data_size < 0) {
            perror("Recvfrom error");
            break;
        }

        // 이더넷 헤더를 확인하여 ipv4와 ipv6 구분함
        struct ethhdr* eth = (struct ethhdr*)buffer;
        if (ntohs(eth->h_proto) == ETH_P_IP) { // IPv4
            //ipv4 패킷 출력 함수 
            ProcessPacketIPv4(buffer, data_size, filter);
        }
        else if (ntohs(eth->h_proto) == ETH_P_IPV6) { // IPv6
         //ipv4 패킷 출력 함수 
            ProcessPacketIPv6(buffer, data_size, filter);
        }

    }

    close(sock_raw); // 소켓 닫기
    free(buffer);
    printf("Finished\n");
    return 0;
}
//DNS 데이터 흐름
// 
//UDP 헤더 처리 : 
// print_udp_header로 소스 / 목적지 포트 출력+다른 UDP헤더 값 출력
//DNS 데이터 처리 :
//  print_dns_header로 헤더 정보 출력.
//  print_dns_payload로 도메인 이름 및 각 섹션 데이터를 출력.
//  print_dns_section을 호출하여 응답 데이터 처리.
/*
*IP헤더 iphdr 구조체
[버퍼]
45 00 00 3c 1c 46 40 00 40 11 b8 61 c0 a8 00 68 c0 a8 00 01 ...
[해석]
45: Version(4) + IHL(5)
00: TOS
00 3c: Total Length (60 bytes)
1c 46: ID
40 00: Fragment Offset
40: TTL (64)
11: Protocol (17 = UDP)
...
*/
void ProcessPacketIPv4(unsigned char* buffer, int size, Filter filter) {
    // 패킷 데이터와 크기, 필터 조건을 입력받음
    struct iphdr* iph = (struct iphdr*)(buffer + sizeof(struct ethhdr));
    // Ethernet 헤더 이후의 데이터를 IP 헤더로 캐스팅

    memset(&source, 0, sizeof(source));
    source.sin_addr.s_addr = iph->saddr;
    memset(&dest, 0, sizeof(dest));
    dest.sin_addr.s_addr = iph->daddr;

    // IP 주소가 필터 조건과 맞지 않으면 처리하지 않음
    if (!match_ip(filter.ip_address, inet_ntoa(source.sin_addr)) &&
        !match_ip(filter.ip_address, inet_ntoa(dest.sin_addr))) {
        return;
    }

    // 프로토콜 확인
    if (iph->protocol == IPPROTO_UDP) {
        // UDP 패킷 처리
        struct udphdr* udph = (struct udphdr*)(buffer + iph->ihl * 4 + sizeof(struct ethhdr));
        int source_port = ntohs(udph->source);
        int dest_port = ntohs(udph->dest);

        // 포트 번호가 필터 조건과 맞지 않으면 처리하지 않음
        if (filter.port != 0 && filter.port != source_port && filter.port != dest_port) {
            return;
        }
        print_ip_header(buffer, size);
        print_udp_header(buffer, size);

        // 응용 계층 필터링
        if (strcmp(filter.application_layer, "dns") == 0) {
            if (source_port == 53 || dest_port == 53) {  // DNS는 일반적으로 포트 53
                print_dns_header(buffer, size);
                print_dns_payload(buffer, size);
            }
        }
        else {
        }

    }
    else if (iph->protocol == IPPROTO_TCP) {
        // TCP 패킷 처리
        struct tcphdr* tcph = (struct tcphdr*)(buffer + iph->ihl * 4 + sizeof(struct ethhdr));
        int source_port = ntohs(tcph->source);
        int dest_port = ntohs(tcph->dest);

        // 포트 번호가 필터 조건과 맞지 않으면 처리하지 않음
        if (filter.port != 0 && filter.port != source_port && filter.port != dest_port) {
            return;
        }

        // TCP 헤더 출력
        print_ip_header(buffer, size);
        print_tcp_header(buffer, size);

        // HTTP 패킷 처리
        if (strcmp(filter.application_layer, "http") == 0) {
            if (source_port == 80 || dest_port == 80) {  // HTTP는 일반적으로 포트 80
                print_http_header(buffer, size);
            }
        }
    }
}


void ProcessPacketIPv6(unsigned char* buffer, int size, Filter filter) {
    struct ip6_hdr* ip6h = (struct ip6_hdr*)(buffer + sizeof(struct ethhdr));
    char source_ip[INET6_ADDRSTRLEN], dest_ip[INET6_ADDRSTRLEN];

    // IP 주소 변환
    inet_ntop(AF_INET6, &ip6h->ip6_src, source_ip, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &ip6h->ip6_dst, dest_ip, INET6_ADDRSTRLEN);

    // IP 필터링
    if (!match_ip(filter.ip_address, source_ip) && !match_ip(filter.ip_address, dest_ip)) {
        return;
    }

    // IPv6 헤더 출력
    print_ip6_header(buffer, size);

    // 프로토콜 처리 (TCP/UDP)
    if (ip6h->ip6_nxt == IPPROTO_UDP) {
        // UDP 처리
        struct udphdr* udph = (struct udphdr*)(buffer + sizeof(struct ethhdr) + sizeof(struct ip6_hdr));
        int source_port = ntohs(udph->source);
        int dest_port = ntohs(udph->dest);

        // 포트 번호 필터링
        if (filter.port != 0 && filter.port != source_port && filter.port != dest_port) {
            return;
        }

        print_udp_header(buffer, size);

        // 응용 계층 필터링
        if (strcmp(filter.application_layer, "dns") == 0) {
            if (source_port == 53 || dest_port == 53) {  // DNS는 일반적으로 포트 53
                print_dns_header(buffer, size);
                print_dns_payload(buffer, size);
            }
        }
    }
    else if (ip6h->ip6_nxt == IPPROTO_TCP) {
        // TCP 처리
        struct tcphdr* tcph = (struct tcphdr*)(buffer + sizeof(struct ethhdr) + sizeof(struct ip6_hdr));
        int source_port = ntohs(tcph->source);
        int dest_port = ntohs(tcph->dest);

        // 포트 번호 필터링
        if (filter.port != 0 && filter.port != source_port && filter.port != dest_port) {
            return;
        }

        print_tcp_header(buffer, size);

        // HTTP 처리
        if (strcmp(filter.application_layer, "http") == 0) {
            if (source_port == 80 || dest_port == 80) {  // HTTP는 일반적으로 포트 80
                print_http_header(buffer, size);
            }
        }
    }
}


// IP 헤더 정보 출력
void print_ip_header(unsigned char* Buffer, int Size) {

    struct iphdr* iph = (struct iphdr*)(Buffer + sizeof(struct ethhdr));
    memset(&source, 0, sizeof(source));
    source.sin_addr.s_addr = iph->saddr;
    memset(&dest, 0, sizeof(dest));
    dest.sin_addr.s_addr = iph->daddr;

    printf("\n           --------------------------------------------------------\n");
    printf("          |                       IP Header                         |\n");
    printf("           --------------------------------------------------------\n");
    printf("                IP Version           |   %d\n", (unsigned int)iph->version); // IP버전 
    printf("                IP Header Length     |   %d Bytes\n", ((unsigned int)(iph->ihl)) * 4); // IP 헤더 길이, 단위는 4바이트 
    printf("                Type Of Service      |   %d\n", (unsigned int)iph->tos); // TOS : 우선순위, 지연,처리량, 신뢰성 등 네트워크 요구사항  
    printf("                Total Length         |   %d Bytes\n", ntohs(iph->tot_len)); //패킷의 전체 크기 (헤더 + 데이터), 단위는 바이트 
    printf("                Identification       |   %d\n", ntohs(iph->id)); // 패킷 식별하는 고유 번호 - 패킷 분할되었을 때 원래 패킷 재조립하는 데 사용됨
    printf("                Time To Live         |   %d\n", (unsigned int)iph->ttl); // TTL : 패킷 생존 시간 - 라우터 지날때마다1씩감소 -루프 방지
    printf("                Protocol             |   %s\n",
        iph->protocol == IPPROTO_TCP ? "TCP" :
        (iph->protocol == IPPROTO_UDP ? "UDP" : "Other")); // 상위 계층 프로토콜 6-TCP, 17-UDP, 그외
    printf("                Header Checksum      |   0x%04x\n", ntohs(iph->check));
    printf("                Source IP            |   %s\n", inet_ntoa(source.sin_addr));
    printf("                Destination IP       |   %s\n", inet_ntoa(dest.sin_addr));
    printf("           --------------------------------------------------------\n");
}

void print_ip6_header(unsigned char* Buffer, int Size) {
    struct ip6_hdr* ip6h = (struct ip6_hdr*)(Buffer + sizeof(struct ethhdr));
    char source_ip[INET6_ADDRSTRLEN], dest_ip[INET6_ADDRSTRLEN];

    // IPv6 주소를 문자열로 변환
    inet_ntop(AF_INET6, &ip6h->ip6_src, source_ip, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &ip6h->ip6_dst, dest_ip, INET6_ADDRSTRLEN);

    printf("\n           --------------------------------------------------------\n");
    printf("          |                     IPv6 Header                         |\n");
    printf("           --------------------------------------------------------\n");
    printf("                IP Version           |   %d\n", (ip6h->ip6_vfc >> 4)); // 상위 4비트가 버전
    printf("                Traffic Class        |   %d\n", (ip6h->ip6_vfc & 0x0F)); // 하위 4비트가 Traffic Class
    printf("                Flow Label           |   0x%05x\n", ntohl(ip6h->ip6_flow) & 0xFFFFF); // 20비트 Flow Label
    printf("                Payload Length       |   %d Bytes\n", ntohs(ip6h->ip6_plen));
    printf("                Next Header          |   %s\n",
        ip6h->ip6_nxt == IPPROTO_TCP ? "TCP" :
        (ip6h->ip6_nxt == IPPROTO_UDP ? "UDP" :
            (ip6h->ip6_nxt == IPPROTO_ICMPV6 ? "ICMPv6" : "Other")));
    printf("                Hop Limit            |   %d\n", ip6h->ip6_hops);
    printf("                Source IP            |   %s\n", source_ip);
    printf("                Destination IP       |   %s\n", dest_ip);
    printf("           --------------------------------------------------------\n");
}


// UDP 헤더 정보 출력 - 헤더는 8바이트 고정크기
// IP 헤더크기(iph ->ihl*4)를 통해 UDP 헤더의 시작지점 계산
// udphr 구조체로 접근하여 데이터 추출
// 각 필드는 네트워크 바이트 순서로 저장되어 있음 -> ntohs()를 사용하여 호스트 바이트 순서로 변환 
void print_udp_header(unsigned char* Buffer, int Size) {
    struct iphdr* iph = (struct iphdr*)(Buffer + sizeof(struct ethhdr));
    struct udphdr* udph = (struct udphdr*)(Buffer + iph->ihl * 4 + sizeof(struct ethhdr));

    printf("\n           --------------------------------------------------------\n");
    printf(COLOR_YELLOW "          |                       UDP Header                       |\n" COLOR_RESET);
    printf("           --------------------------------------------------------\n");
    printf(COLOR_YELLOW "                Source Port          |   " COLOR_RESET "%u\n", ntohs(udph->source));
    printf(COLOR_YELLOW "                Destination Port     |   " COLOR_RESET "%u\n", ntohs(udph->dest));
    printf(COLOR_YELLOW "                UDP Length           |   " COLOR_RESET "%d\n", ntohs(udph->len)); // UDP헤더 + payload 데이터그램의 전체 크기
    printf(COLOR_YELLOW "                UDP Checksum         |   " COLOR_RESET "0x%04x\n", ntohs(udph->check));
    printf("           --------------------------------------------------------\n");
}

// DNS 헤더 정보 출력 
void print_dns_header(unsigned char* Buffer, int Size) {
    struct iphdr* iph = (struct iphdr*)(Buffer + sizeof(struct ethhdr));
    struct udphdr* udph = (struct udphdr*)(Buffer + iph->ihl * 4 + sizeof(struct ethhdr));

    // UDP헤더 뒤에 DNS 헤더 위치함
    unsigned char* dns_header = Buffer + iph->ihl * 4 + sizeof(struct ethhdr) + sizeof(struct udphdr);

    // 각 필드는 모두 16비트
    printf("\n           --------------------------------------------------------\n");
    printf(COLOR_BLUE "          |                       DNS Header                       |\n" COLOR_RESET);
    printf("           --------------------------------------------------------\n");

    // Transaction ID
    printf(COLOR_BLUE "                Transaction ID       |   " COLOR_RESET "0x%02x%02x\n", dns_header[0], dns_header[1]);

    // Flags
    printf(COLOR_BLUE "                Flags                |   " COLOR_RESET "0x%02x%02x\n", dns_header[2], dns_header[3]); // 요청, 응답 구분 0:요청, 1:응답

    // Questions
    printf(COLOR_BLUE "                Questions            |   " COLOR_RESET "%d\n", (dns_header[4] << 8) + dns_header[5]); // 요청에 포함된 질문의 개수 - 대부분 1

    // Answer RRs
    printf(COLOR_BLUE "                Answer RRs           |   " COLOR_RESET "%d\n", (dns_header[6] << 8) + dns_header[7]); // DNS 서버가 반환하는 IP 주소 개수

    // Authority RRs
    printf(COLOR_BLUE "                Authority RRs        |   " COLOR_RESET "%d\n", (dns_header[8] << 8) + dns_header[9]); // 권한 있는 네임 서버의 리소스 레코드 개수

    // Additional RRs
    printf(COLOR_BLUE "                Additional RRs       |   " COLOR_RESET "%d\n", (dns_header[10] << 8) + dns_header[11]); // 추가 정보 개수 (A레코드 등)

    printf("           --------------------------------------------------------\n");
}


/*
수정사항
Dns Payload

질문(Query): 클라이언트가 DNS 서버에 요청한 도메인 정보
응답(Answer): 서버가 제공하는 도메인에 대한 답
권한(Authority): 해당 도메인을 관리하는 네임서버 정보
추가(Additional): 네임서버와 관련된 추가 정보

4가지 섹션으로 구분되어 있음

Header에 있는 Answer Count에 의해 결정됨



*/

//DNS 요청/응답 도메인 이름, 퀴리 데이터 출력
//응답,권한,추가 섹션 처리 
void print_dns_payload(unsigned char* Buffer, int Size) {
    struct iphdr* iph = (struct iphdr*)(Buffer + sizeof(struct ethhdr));
    struct udphdr* udph = (struct udphdr*)(Buffer + iph->ihl * 4 + sizeof(struct ethhdr));
    unsigned char* dns_header = Buffer + iph->ihl * 4 + sizeof(struct ethhdr) + sizeof(struct udphdr);
    unsigned char* query_section = dns_header + 12;
    unsigned char* reader = query_section;

    printf("\n           --------------------------------------------------------\n");
    printf(COLOR_CYAN "          |                   DNS Payload (Query)                  |\n" COLOR_RESET);
    printf("           --------------------------------------------------------\n");

    // 도메인 이름 추출
    char domain_name[256];
    reader = read_compressed_domain_name(reader, dns_header, domain_name);
    printf(COLOR_CYAN "                Query:              |   " COLOR_RESET "%s\n", domain_name);

    // 쿼리 타입과 클래스 출력
    unsigned short query_type = ntohs(*(unsigned short*)reader);
    reader += 2;
    unsigned short query_class = ntohs(*(unsigned short*)reader);
    reader += 2;
    printf(COLOR_CYAN "                Query Type:         |   " COLOR_RESET "%u\n", query_type);
    printf(COLOR_CYAN "                Query Class:        |   " COLOR_RESET "%u\n", query_class);
    printf("           --------------------------------------------------------\n");

    // Answer Section
    int answer_count = ntohs(*(unsigned short*)(dns_header + 6));
    print_dns_section("Answer", &reader, answer_count, dns_header);

    // Authority Section
    int authority_count = ntohs(*(unsigned short*)(dns_header + 8));
    print_dns_section("Authority", &reader, authority_count, dns_header);

    // Additional Section
    int additional_count = ntohs(*(unsigned short*)(dns_header + 10));
    print_dns_section("Additional", &reader, additional_count, dns_header);
}


// DNS 응답 메시지에서 정보를 정리해 구분
void print_dns_section(const char* section_name, unsigned char** reader, int section_count, unsigned char* buffer) {
    if (section_count > 0) {
        printf("\n           --------------------------------------------------------\n");
        printf(COLOR_CYAN "          |                      DNS %s Section                    |\n" COLOR_RESET, section_name);
        printf("           --------------------------------------------------------\n");
        
        for (int i = 0; i < section_count; i++) {
            char domain_name[256] = { 0 };
            *reader = read_compressed_domain_name(*reader, buffer, domain_name);

            // 레코드 타입, 클래스, TTL, 데이터 길이를 읽음
            unsigned short type = ntohs(*(unsigned short*)*reader);
            *reader += 2;
            unsigned short class = ntohs(*(unsigned short*)*reader);
            *reader += 2;
            unsigned int ttl = ntohl(*(unsigned int*)*reader);
            *reader += 4;
            unsigned short data_len = ntohs(*(unsigned short*)*reader);
            *reader += 2;

            if (type == 41) {
                // OPT 레코(type == 41)드의 경우, 도메인 이름은 비어 있음 (루트 도메인)
                printf(COLOR_CYAN "                Name                 |   " COLOR_RESET "(root)\n");

                printf(COLOR_CYAN "                Type                 |   " COLOR_RESET "OPT (41)\n");

                // OPT 레코드의 CLASS 필드는 송신자의 UDP 페이로드 크기를 나타냄
                printf(COLOR_CYAN "                UDP Payload Size     |   " COLOR_RESET "%u\n", class);

                // OPT 레코드에서 TTL 필드는 확장 RCODE, 버전 및 플래그로 재사용됨
                unsigned char ext_rcode = (ttl >> 24) & 0xFF;
                unsigned char edns_version = (ttl >> 16) & 0xFF;
                unsigned short z = ttl & 0xFFFF;

                printf(COLOR_CYAN "                Extended RCODE       |   " COLOR_RESET "%u\n", ext_rcode);
                printf(COLOR_CYAN "                EDNS Version         |   " COLOR_RESET "%u\n", edns_version);
                printf(COLOR_CYAN "                Z Flags              |   " COLOR_RESET "0x%04x\n", z);
                printf(COLOR_CYAN "                Data Length          |   " COLOR_RESET "%u\n", data_len);

                // RDATA: 가변 길이 옵션 데이터
                if (data_len > 0) {
                    unsigned char* data_end = *reader + data_len;
                    while (*reader < data_end) {
                        unsigned short option_code = ntohs(*(unsigned short*)*reader);
                        *reader += 2;
                        unsigned short option_length = ntohs(*(unsigned short*)*reader);
                        *reader += 2;

                        printf(COLOR_CYAN "                Option Code          |   " COLOR_RESET "%u\n", option_code);
                        printf(COLOR_CYAN "                Option Length        |   " COLOR_RESET "%u\n", option_length);

                        printf(COLOR_CYAN "                Option Data          |   " COLOR_RESET);
                        for (int j = 0; j < option_length; j++) {
                            printf("%02x ", (*reader)[j]);
                        }
                        printf("\n");
                        *reader += option_length;
                    }
                } else {
                    printf(COLOR_CYAN "                Options              |   " COLOR_RESET "None\n");
                }
            } else {
                printf(COLOR_CYAN "                Domain Name          |   " COLOR_RESET "%s\n", domain_name);

                // Type - 문자열로 변경 후 출력
                // 레코드 타입에 따른 텍스트 출력
                const char* type_str = "";
                switch (type) {
                    case 1: type_str = "A (IPv4 Address)"; break;
                    case 2: type_str = "NS (Name Server)"; break;
                    case 5: type_str = "CNAME (Canonical Name)"; break;
                    case 6: type_str = "SOA (Start of Authority)"; break;
                    case 28: type_str = "AAAA (IPv6 Address)"; break;
                    default: type_str = "Unknown"; break;
                }
                printf(COLOR_CYAN "                Type                 |   " COLOR_RESET "%s\n", type_str);

                // Class
                printf(COLOR_CYAN "                Class                |   " COLOR_RESET "%u\n", class);

                // TTL
                printf(COLOR_CYAN "                TTL                  |   " COLOR_RESET "%u\n", ttl);

                // Data Length
                printf(COLOR_CYAN "                Data Length          |   " COLOR_RESET "%u\n", data_len);

                
                // 타입별 데이터 출력
                if (data_len > 0) {
                    switch (type) {
                        case 1: { // A Record (IPv4 Address)
                            char ipv4[INET_ADDRSTRLEN];
                            inet_ntop(AF_INET, *reader, ipv4, INET_ADDRSTRLEN);
                            printf(COLOR_CYAN "                IPv4 Address         |   " COLOR_RESET "%s\n", ipv4);
                            *reader += data_len;
                            break;
                        }
                        case 28: { // AAAA Record (IPv6 Address)
                            char ipv6[INET6_ADDRSTRLEN];
                            inet_ntop(AF_INET6, *reader, ipv6, INET6_ADDRSTRLEN);
                            printf(COLOR_CYAN "                IPv6 Address         |   " COLOR_RESET "%s\n", ipv6);
                            *reader += data_len;
                            break;
                        }
                        case 5: { // CNAME Record
                            unsigned char* data_start = *reader;
                            char cname[256] = { 0 };
                            *reader = read_compressed_domain_name(*reader, buffer, cname);
                            printf(COLOR_CYAN "                CNAME                |   " COLOR_RESET "%s\n", cname);
                            int bytes_read = *reader - data_start;
                            if (bytes_read < data_len) {
                                *reader += data_len - bytes_read;
                            } else if (bytes_read > data_len) {
                                fprintf(stderr, "오류: CNAME 레코드에서 데이터 길이보다 더 많은 바이트를 읽었습니다\n");
                            }
                            break;
                        }
                        case 2: { // NS Record
                            unsigned char* data_start = *reader;
                            char ns[256] = { 0 };
                            *reader = read_compressed_domain_name(*reader, buffer, ns);
                            printf(COLOR_CYAN "                Name Server          |   " COLOR_RESET "%s\n", ns);
                            int bytes_read = *reader - data_start;
                            if (bytes_read < data_len) {
                                *reader += data_len - bytes_read;
                            } else if (bytes_read > data_len) {
                                fprintf(stderr, "오류: NS 레코드에서 데이터 길이보다 더 많은 바이트를 읽었습니다\n");
                            }
                            break;
                        }
                        case 6: { // SOA Record
                            unsigned char* data_start = *reader;
                            char mname[256] = {0};
                            *reader = read_compressed_domain_name(*reader, buffer, mname);

                            char rname[256] = {0};
                            *reader = read_compressed_domain_name(*reader, buffer, rname);

                            unsigned int serial = ntohl(*(unsigned int*)*reader);
                            *reader += 4;
                            unsigned int refresh = ntohl(*(unsigned int*)*reader);
                            *reader += 4;
                            unsigned int retry = ntohl(*(unsigned int*)*reader);
                            *reader += 4;
                            unsigned int expire = ntohl(*(unsigned int*)*reader);
                            *reader += 4;
                            unsigned int minimum = ntohl(*(unsigned int*)*reader);
                            *reader += 4;

                            printf(COLOR_CYAN "                Primary NS           |   " COLOR_RESET "%s\n", mname);
                            printf(COLOR_CYAN "                Responsible Mailbox  |   " COLOR_RESET "%s\n", rname);
                            printf(COLOR_CYAN "                Serial Number        |   " COLOR_RESET "%u\n", serial);
                            printf(COLOR_CYAN "                Refresh Interval     |   " COLOR_RESET "%u\n", refresh);
                            printf(COLOR_CYAN "                Retry Interval       |   " COLOR_RESET "%u\n", retry);
                            printf(COLOR_CYAN "                Expire Limit         |   " COLOR_RESET "%u\n", expire);
                            printf(COLOR_CYAN "                Minimum TTL          |   " COLOR_RESET "%u\n", minimum);

                            int bytes_read = *reader - data_start;
                            if (bytes_read < data_len) {
                                *reader += data_len - bytes_read;
                            } else if (bytes_read > data_len) {
                                fprintf(stderr, "오류: SOA 레코드에서 데이터 길이보다 더 많은 바이트를 읽었습니다\n");
                            }
                            break;
                        }
                        default: { // 기타 데이터는 16진수 값으로 출력됨
                            printf(COLOR_CYAN "                Raw Data             |   " COLOR_RESET);
                            for (int j = 0; j < data_len; j++) {
                                printf("%02x ", (*reader)[j]);
                            }
                            printf("\n");
                            *reader += data_len;
                            break;
                        }
                    }
                } else {
                    printf(COLOR_CYAN "                Data                 |   " COLOR_RESET "None\n");
                }
            }

            printf("           --------------------------------------------------------\n");
        }
    }
}



// TCP 헤더 정보 출력
// 네트워크 계층 구조에 따라 이더넷 헤더와 IP헤더 크기를 합하여 TCP헤더 위치를 찾음
// struct tcphdr* tcph = (struct tcphdr*)(Buffer + sizeof(struct ethhdr) + iph->ihl * 4);

void print_tcp_header(unsigned char* Buffer, int Size) {
    struct iphdr* iph = (struct iphdr*)(Buffer + sizeof(struct ethhdr)); //IP헤더 크기 계산
    struct tcphdr* tcph = (struct tcphdr*)(Buffer + iph->ihl * 4 + sizeof(struct ethhdr)); //TCP헤더 시작 위치

    printf("\n           --------------------------------------------------------\n");
    printf(COLOR_MAGENTA "          |                       TCP Header                       |\n" COLOR_RESET);
    printf("           --------------------------------------------------------\n");
    
    // 예시 버퍼
    // 00 50 | c3 9e | a1 b2 c3 d4 | e5 f6 a7 b8 | 80 | 1|8| 00 e5 | 72 10 | 00 00 -> 16진수
    //ntohs (Network to Host Short): 16비트(2바이트)값을 변환 ,ntohl(Network to Host Long) : 32비트(4바이트) 값을 변환
    // 아래에서 각 필드마다 10진수로 변환 

    // Source Port
    printf(COLOR_MAGENTA "                Source Port          |   " COLOR_RESET "%u\n", ntohs(tcph->source));
    // 00 50 = 80 (HTTP 포트번호)
 
    // Destination Port
    printf(COLOR_MAGENTA "                Destination Port     |   " COLOR_RESET "%u\n", ntohs(tcph->dest));
    // c3 9e = 50046 (TCP 헤더 수신 포트)

    // Sequence Number
    printf(COLOR_MAGENTA "                Sequence Number      |   " COLOR_RESET "%u\n", ntohl(tcph->seq));
    // a1 b2 c3 d4 = 2712847316 (순서번호)

    // Acknowledgment Number
    printf(COLOR_MAGENTA "                Acknowledgment Number|   " COLOR_RESET "%u\n", ntohl(tcph->ack_seq));
    //e5 f6 a7 b8  = 3852308536 (수신 측에서 확인한 마지막 바이트 번호의 다음 값)
 
    // Data Offset
    printf(COLOR_MAGENTA "                Data Offset          |   " COLOR_RESET "%d Bytes\n", tcph->doff * 4);
    // 80 = 8 * 4 byte (TCP 헤더 크기)

    // Flags
    printf(COLOR_MAGENTA "                Flags                |   " COLOR_RESET);
    if (tcph->fin) printf("FIN "); //연결 종료 요청
    if (tcph->syn) printf("SYN "); //연결 요청
    if (tcph->rst) printf("RST "); //재 연결 종료
    if (tcph->psh) printf("PSH "); //애플리케이션 계층으로 밀어넣기
    if (tcph->ack) printf("ACK "); //응답
    if (tcph->urg) printf("URG "); // 밀어넣기
    printf("\n");
    //8  = 0b00011000 = ACK + PSH 플래그 설정 (패킷의 플래그 값)

    // Window Size
    printf(COLOR_MAGENTA "                Window Size          |   " COLOR_RESET "%d\n", ntohs(tcph->window));
    //00 e5  = 229 (수신 측이 허용 가능한 데이터 크기)

    // Checksum
    printf(COLOR_MAGENTA "                Checksum             |   " COLOR_RESET "0x%04x\n", ntohs(tcph->check));
    //72 10 = 0x7210 (TCP 헤더와 데이터를 검증하는 값)

    // Urgent Pointer
    printf(COLOR_MAGENTA "                Urgent Pointer       |   " COLOR_RESET "%d\n", tcph->urg_ptr);
    //00 00  = 0 (긴급 데이터)

    printf("           --------------------------------------------------------\n");
}


void print_http_header(unsigned char* Buffer, int Size) {
    struct iphdr* iph = (struct iphdr*)(Buffer + sizeof(struct ethhdr)); //IP 헤더 위치 계산
    struct tcphdr* tcph = (struct tcphdr*)(Buffer + iph->ihl * 4 + sizeof(struct ethhdr)); //TCP 헤더 위치 계산
    int header_size = sizeof(struct ethhdr) + iph->ihl * 4 + tcph->doff * 4;//더넷 헤더 + IP 헤더 + TCP 헤더의 총 길이를 계산하여 HTTP헤더(페이로드 시작) 위치 찾음

    int payload_size = Size - header_size;    // 전체 패킷 크기에서 헤더 크기를 빼서 HTTP 페이로드 전체 크기를 계산

    // 위 계산을 통해 페이로드 사이드가 0 이하일 경우 데이터가 없음,데이터가 없음을 출력
    // 3 way handshaking 같은 경우가 해당됨

    if (payload_size <= 0) {
        printf("\n           --------------------------------------------------------\n");
        printf(COLOR_MAGENTA "          |                       HTTP Header                      |\n" COLOR_RESET);
        printf("           --------------------------------------------------------\n");
        printf(COLOR_MAGENTA "                No HTTP payload detected\n" COLOR_RESET);
        printf("           --------------------------------------------------------\n");
        return; //데이터가 없으므로 함수 리턴
    }
    // 데이터가 있는 경우
    printf("\n           --------------------------------------------------------\n");
    printf(COLOR_MAGENTA "          |               Application (HTTP) Header                |\n" COLOR_RESET);
    printf("           --------------------------------------------------------\n");

    const unsigned char* payload = Buffer + header_size;

    // HTTP 헤더 데이터 출력 (페이로드를 1바이트씩 처리)
    for (int i = 0; i < payload_size; i++) {
        // 헤더 끝("\r\n\r\n" 감지를 통해)일 경우 종료, 헤더가 끝나면 "\r\n\r\n" 뒤에는 실질 데이터 바디 부분 존재
        if (payload[i] == '\r' && payload[i + 1] == '\n' && payload[i + 2] == '\r' && payload[i + 3] == '\n') {
            printf("\n");
            break;
        }
        // HTTP 페이로드를 한 글자씩 출력
        printf("%c", payload[i]);
    }

    printf("           --------------------------------------------------------\n");
}

// 압축된 도메인 이름 처리 - DNS 패킷 크기를 줄이기 위해 사용됨 
// 압축된 경우 상위 2비트 -> 0xC0 
unsigned char* read_compressed_domain_name(unsigned char* reader, unsigned char* buffer, char* result) {
    char domain[256];// 압축 해제된 도메인 이름을 저장할 임시 버퍼
    int pos = 0, jumped = 0;  // 도메인 이름 저장 위치를 가리키는 인덱스
    unsigned char* ptr = reader; // 현재 처리 중인 위치를 나타내는 포인터

    // 도메인 이름 끝(바이트 값 0)까지 반복
    while (*ptr != 0) {
        if (*ptr >= 0xc0) {  // 압축 포인터
            if (!jumped) reader = ptr + 2;  // 첫 압축 포인터에서는 원래 reader를 저장
            ptr = buffer + ((*ptr & 0x3F) << 8 | *(ptr + 1));  // 포인터 주소 계산
            jumped = 1;  // 압축된 도메인 이름 처리 중임을 표시
        }
        else {  // 일반 도메인 이름
            int len = *ptr++;
            for (int i = 0; i < len; i++) {
                domain[pos++] = *ptr++;
            }
            domain[pos++] = '.';  // 도메인 이름 구분자
        }
    }

    domain[--pos] = '\0';  // 마지막 '.' 제거
    strcpy(result, domain);
    if (!jumped) reader = ptr + 1;  // 압축 포인터를 따르지 않았다면 reader를 이동
    return reader;
}
