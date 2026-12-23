 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 

#include <intrin.h>
#include "anti_vm.h"

 
static void cs_0(volatile char *d)
{
	d[0] = 'V';
	d[1] = 'M';
	d[2] = 'w';
	d[3] = 'a';
	d[4] = 'r';
	d[5] = 'e';
	d[6] = 'V';
	d[7] = 'M';
	d[8] = 'w';
	d[9] = 'a';
	d[10] = 'r';
	d[11] = 'e';
	d[12] = 0;
}

static void cs_1(volatile char *d)
{
	d[0] = 'V';
	d[1] = 'B';
	d[2] = 'o';
	d[3] = 'x';
	d[4] = 'V';
	d[5] = 'B';
	d[6] = 'o';
	d[7] = 'x';
	d[8] = 'V';
	d[9] = 'B';
	d[10] = 'o';
	d[11] = 'x';
	d[12] = 0;
}

static void cs_2(volatile char *d)
{
	d[0] = 'K';
	d[1] = 'V';
	d[2] = 'M';
	d[3] = 'K';
	d[4] = 'V';
	d[5] = 'M';
	d[6] = 'K';
	d[7] = 'V';
	d[8] = 'M';
	d[9] = 0;
}

static void cs_3(volatile char *d)
{
	d[0] = 'T';
	d[1] = 'C';
	d[2] = 'G';
	d[3] = 'T';
	d[4] = 'C';
	d[5] = 'G';
	d[6] = 'T';
	d[7] = 'C';
	d[8] = 'G';
	d[9] = 'T';
	d[10] = 'C';
	d[11] = 'G';
	d[12] = 0;
}

static void cs_4(volatile char *d)
{
	d[0] = 'M';
	d[1] = 'i';
	d[2] = 'c';
	d[3] = 'r';
	d[4] = 'o';
	d[5] = 's';
	d[6] = 'o';
	d[7] = 'f';
	d[8] = 't';
	d[9] = ' ';
	d[10] = 'H';
	d[11] = 'v';
	d[12] = 0;
}

static void cs_5(volatile char *d)
{
	d[0] = 'X';
	d[1] = 'e';
	d[2] = 'n';
	d[3] = 'V';
	d[4] = 'M';
	d[5] = 'M';
	d[6] = 'X';
	d[7] = 'e';
	d[8] = 'n';
	d[9] = 'V';
	d[10] = 'M';
	d[11] = 'M';
	d[12] = 0;
}

static void cs_6(volatile char *d)
{
	d[0] = 'p';
	d[1] = 'r';
	d[2] = 'l';
	d[3] = ' ';
	d[4] = 'h';
	d[5] = 'y';
	d[6] = 'p';
	d[7] = 'e';
	d[8] = 'r';
	d[9] = 'v';
	d[10] = 0;
}

static void cs_7(volatile char *d)
{
	d[0] = 'v';
	d[1] = 'm';
	d[2] = 'w';
	d[3] = 'a';
	d[4] = 'r';
	d[5] = 'e';
	d[6] = 0;
}

static void cs_8(volatile char *d)
{
	d[0] = 'v';
	d[1] = 'i';
	d[2] = 'r';
	d[3] = 't';
	d[4] = 'u';
	d[5] = 'a';
	d[6] = 'l';
	d[7] = 'b';
	d[8] = 'o';
	d[9] = 'x';
	d[10] = 0;
}

static void cs_9(volatile char *d)
{
	d[0] = 'i';
	d[1] = 'n';
	d[2] = 'n';
	d[3] = 'o';
	d[4] = 't';
	d[5] = 'e';
	d[6] = 'k';
	d[7] = 0;
}

static void cs_10(volatile char *d)
{
	d[0] = 'v';
	d[1] = 'b';
	d[2] = 'o';
	d[3] = 'x';
	d[4] = 0;
}

static void cs_11(volatile char *d)
{
	d[0] = 'q';
	d[1] = 'e';
	d[2] = 'm';
	d[3] = 'u';
	d[4] = 0;
}

static void cs_12(volatile char *d)
{
	d[0] = 'k';
	d[1] = 'v';
	d[2] = 'm';
	d[3] = 0;
}

static void cs_13(volatile char *d)
{
	d[0] = 's';
	d[1] = 'e';
	d[2] = 'a';
	d[3] = 'b';
	d[4] = 'i';
	d[5] = 'o';
	d[6] = 's';
	d[7] = 0;
}

static void cs_14(volatile char *d)
{
	d[0] = 'b';
	d[1] = 'o';
	d[2] = 'c';
	d[3] = 'h';
	d[4] = 's';
	d[5] = 0;
}

static void cs_15(volatile char *d)
{
	d[0] = 'x';
	d[1] = 'e';
	d[2] = 'n';
	d[3] = 0;
}

static void cs_16(volatile char *d)
{
	d[0] = 'p';
	d[1] = 'a';
	d[2] = 'r';
	d[3] = 'a';
	d[4] = 'l';
	d[5] = 'l';
	d[6] = 'e';
	d[7] = 'l';
	d[8] = 's';
	d[9] = 0;
}

static void cs_17(volatile char *d)
{
	d[0] = 'p';
	d[1] = 'r';
	d[2] = 'l';
	d[3] = ' ';
	d[4] = 0;
}

static void cs_18(volatile char *d)
{
	d[0] = 'v';
	d[1] = 'i';
	d[2] = 'r';
	d[3] = 't';
	d[4] = 'u';
	d[5] = 'a';
	d[6] = 'l';
	d[7] = ' ';
	d[8] = 'm';
	d[9] = 'a';
	d[10] = 'c';
	d[11] = 'h';
	d[12] = 'i';
	d[13] = 'n';
	d[14] = 'e';
	d[15] = 0;
}

static void cs_19(volatile char *d)
{
	d[0] = 'h';
	d[1] = 'y';
	d[2] = 'p';
	d[3] = 'e';
	d[4] = 'r';
	d[5] = '-';
	d[6] = 'v';
	d[7] = 0;
}

static void cs_20(volatile char *d)
{
	d[0] = 'm';
	d[1] = 'i';
	d[2] = 'c';
	d[3] = 'r';
	d[4] = 'o';
	d[5] = 's';
	d[6] = 'o';
	d[7] = 'f';
	d[8] = 't';
	d[9] = ' ';
	d[10] = 'h';
	d[11] = 'v';
	d[12] = 0;
}

static void cs_21(volatile char *d)
{
	d[0] = 'b';
	d[1] = 'h';
	d[2] = 'y';
	d[3] = 'v';
	d[4] = 'e';
	d[5] = 0;
}

static void ws_22(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'y';
	d[2] = L's';
	d[3] = L't';
	d[4] = L'e';
	d[5] = L'm';
	d[6] = L'M';
	d[7] = L'a';
	d[8] = L'n';
	d[9] = L'u';
	d[10] = L'f';
	d[11] = L'a';
	d[12] = L'c';
	d[13] = L't';
	d[14] = L'u';
	d[15] = L'r';
	d[16] = L'e';
	d[17] = L'r';
	d[18] = 0;
}

static void ws_23(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'y';
	d[2] = L's';
	d[3] = L't';
	d[4] = L'e';
	d[5] = L'm';
	d[6] = L'P';
	d[7] = L'r';
	d[8] = L'o';
	d[9] = L'd';
	d[10] = L'u';
	d[11] = L'c';
	d[12] = L't';
	d[13] = L'N';
	d[14] = L'a';
	d[15] = L'm';
	d[16] = L'e';
	d[17] = 0;
}

static void ws_24(volatile wchar_t *d)
{
	d[0] = L'B';
	d[1] = L'I';
	d[2] = L'O';
	d[3] = L'S';
	d[4] = L'V';
	d[5] = L'e';
	d[6] = L'n';
	d[7] = L'd';
	d[8] = L'o';
	d[9] = L'r';
	d[10] = 0;
}

static void ws_25(volatile wchar_t *d)
{
	d[0] = L'B';
	d[1] = L'I';
	d[2] = L'O';
	d[3] = L'S';
	d[4] = L'V';
	d[5] = L'e';
	d[6] = L'r';
	d[7] = L's';
	d[8] = L'i';
	d[9] = L'o';
	d[10] = L'n';
	d[11] = 0;
}

static void ws_26(volatile wchar_t *d)
{
	d[0] = L'B';
	d[1] = L'a';
	d[2] = L's';
	d[3] = L'e';
	d[4] = L'B';
	d[5] = L'o';
	d[6] = L'a';
	d[7] = L'r';
	d[8] = L'd';
	d[9] = L'M';
	d[10] = L'a';
	d[11] = L'n';
	d[12] = L'u';
	d[13] = L'f';
	d[14] = L'a';
	d[15] = L'c';
	d[16] = L't';
	d[17] = L'u';
	d[18] = L'r';
	d[19] = L'e';
	d[20] = L'r';
	d[21] = 0;
}

static void ws_27(volatile wchar_t *d)
{
	d[0] = L'H';
	d[1] = L'A';
	d[2] = L'R';
	d[3] = L'D';
	d[4] = L'W';
	d[5] = L'A';
	d[6] = L'R';
	d[7] = L'E';
	d[8] = L'\\';
	d[9] = L'D';
	d[10] = L'E';
	d[11] = L'S';
	d[12] = L'C';
	d[13] = L'R';
	d[14] = L'I';
	d[15] = L'P';
	d[16] = L'T';
	d[17] = L'I';
	d[18] = L'O';
	d[19] = L'N';
	d[20] = L'\\';
	d[21] = L'S';
	d[22] = L'y';
	d[23] = L's';
	d[24] = L't';
	d[25] = L'e';
	d[26] = L'm';
	d[27] = L'\\';
	d[28] = L'B';
	d[29] = L'I';
	d[30] = L'O';
	d[31] = L'S';
	d[32] = 0;
}

static void ws_28(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'O';
	d[2] = L'F';
	d[3] = L'T';
	d[4] = L'W';
	d[5] = L'A';
	d[6] = L'R';
	d[7] = L'E';
	d[8] = L'\\';
	d[9] = L'V';
	d[10] = L'M';
	d[11] = L'w';
	d[12] = L'a';
	d[13] = L'r';
	d[14] = L'e';
	d[15] = L',';
	d[16] = L' ';
	d[17] = L'I';
	d[18] = L'n';
	d[19] = L'c';
	d[20] = L'.';
	d[21] = L'\\';
	d[22] = L'V';
	d[23] = L'M';
	d[24] = L'w';
	d[25] = L'a';
	d[26] = L'r';
	d[27] = L'e';
	d[28] = L' ';
	d[29] = L'T';
	d[30] = L'o';
	d[31] = L'o';
	d[32] = L'l';
	d[33] = L's';
	d[34] = 0;
}

static void ws_29(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'O';
	d[2] = L'F';
	d[3] = L'T';
	d[4] = L'W';
	d[5] = L'A';
	d[6] = L'R';
	d[7] = L'E';
	d[8] = L'\\';
	d[9] = L'O';
	d[10] = L'r';
	d[11] = L'a';
	d[12] = L'c';
	d[13] = L'l';
	d[14] = L'e';
	d[15] = L'\\';
	d[16] = L'V';
	d[17] = L'i';
	d[18] = L'r';
	d[19] = L't';
	d[20] = L'u';
	d[21] = L'a';
	d[22] = L'l';
	d[23] = L'B';
	d[24] = L'o';
	d[25] = L'x';
	d[26] = L' ';
	d[27] = L'G';
	d[28] = L'u';
	d[29] = L'e';
	d[30] = L's';
	d[31] = L't';
	d[32] = L' ';
	d[33] = L'A';
	d[34] = L'd';
	d[35] = L'd';
	d[36] = L'i';
	d[37] = L't';
	d[38] = L'i';
	d[39] = L'o';
	d[40] = L'n';
	d[41] = L's';
	d[42] = 0;
}

static void ws_30(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'O';
	d[2] = L'F';
	d[3] = L'T';
	d[4] = L'W';
	d[5] = L'A';
	d[6] = L'R';
	d[7] = L'E';
	d[8] = L'\\';
	d[9] = L'M';
	d[10] = L'i';
	d[11] = L'c';
	d[12] = L'r';
	d[13] = L'o';
	d[14] = L's';
	d[15] = L'o';
	d[16] = L'f';
	d[17] = L't';
	d[18] = L'\\';
	d[19] = L'V';
	d[20] = L'i';
	d[21] = L'r';
	d[22] = L't';
	d[23] = L'u';
	d[24] = L'a';
	d[25] = L'l';
	d[26] = L' ';
	d[27] = L'M';
	d[28] = L'a';
	d[29] = L'c';
	d[30] = L'h';
	d[31] = L'i';
	d[32] = L'n';
	d[33] = L'e';
	d[34] = L'\\';
	d[35] = L'G';
	d[36] = L'u';
	d[37] = L'e';
	d[38] = L's';
	d[39] = L't';
	d[40] = L'\\';
	d[41] = L'P';
	d[42] = L'a';
	d[43] = L'r';
	d[44] = L'a';
	d[45] = L'm';
	d[46] = L'e';
	d[47] = L't';
	d[48] = L'e';
	d[49] = L'r';
	d[50] = L's';
	d[51] = 0;
}

static void ws_31(volatile wchar_t *d)
{
	d[0] = L'H';
	d[1] = L'o';
	d[2] = L's';
	d[3] = L't';
	d[4] = L'N';
	d[5] = L'a';
	d[6] = L'm';
	d[7] = L'e';
	d[8] = 0;
}

static void ws_32(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'Y';
	d[2] = L'S';
	d[3] = L'T';
	d[4] = L'E';
	d[5] = L'M';
	d[6] = L'\\';
	d[7] = L'C';
	d[8] = L'u';
	d[9] = L'r';
	d[10] = L'r';
	d[11] = L'e';
	d[12] = L'n';
	d[13] = L't';
	d[14] = L'C';
	d[15] = L'o';
	d[16] = L'n';
	d[17] = L't';
	d[18] = L'r';
	d[19] = L'o';
	d[20] = L'l';
	d[21] = L'S';
	d[22] = L'e';
	d[23] = L't';
	d[24] = L'\\';
	d[25] = L'S';
	d[26] = L'e';
	d[27] = L'r';
	d[28] = L'v';
	d[29] = L'i';
	d[30] = L'c';
	d[31] = L'e';
	d[32] = L's';
	d[33] = L'\\';
	d[34] = 0;
}

static void ws_33(volatile wchar_t *d)
{
	d[0] = L'V';
	d[1] = L'B';
	d[2] = L'o';
	d[3] = L'x';
	d[4] = L'S';
	d[5] = L'e';
	d[6] = L'r';
	d[7] = L'v';
	d[8] = L'i';
	d[9] = L'c';
	d[10] = L'e';
	d[11] = L'.';
	d[12] = L'e';
	d[13] = L'x';
	d[14] = L'e';
	d[15] = 0;
}

static void ws_34(volatile wchar_t *d)
{
	d[0] = L'V';
	d[1] = L'B';
	d[2] = L'o';
	d[3] = L'x';
	d[4] = L'T';
	d[5] = L'r';
	d[6] = L'a';
	d[7] = L'y';
	d[8] = L'.';
	d[9] = L'e';
	d[10] = L'x';
	d[11] = L'e';
	d[12] = 0;
}

static void ws_35(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'm';
	d[2] = L't';
	d[3] = L'o';
	d[4] = L'o';
	d[5] = L'l';
	d[6] = L's';
	d[7] = L'd';
	d[8] = L'.';
	d[9] = L'e';
	d[10] = L'x';
	d[11] = L'e';
	d[12] = 0;
}

static void ws_36(volatile wchar_t *d)
{
	d[0] = L'q';
	d[1] = L'e';
	d[2] = L'm';
	d[3] = L'u';
	d[4] = L'-';
	d[5] = L'g';
	d[6] = L'a';
	d[7] = L'.';
	d[8] = L'e';
	d[9] = L'x';
	d[10] = L'e';
	d[11] = 0;
}

static void ws_37(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'm';
	d[2] = L'w';
	d[3] = L'a';
	d[4] = L'r';
	d[5] = L'e';
	d[6] = L'-';
	d[7] = L'u';
	d[8] = L's';
	d[9] = L'e';
	d[10] = L'r';
	d[11] = L'.';
	d[12] = L'e';
	d[13] = L'x';
	d[14] = L'e';
	d[15] = 0;
}

static void ws_38(volatile wchar_t *d)
{
	d[0] = L'p';
	d[1] = L'r';
	d[2] = L'l';
	d[3] = L'_';
	d[4] = L't';
	d[5] = L'o';
	d[6] = L'o';
	d[7] = L'l';
	d[8] = L's';
	d[9] = L'.';
	d[10] = L'e';
	d[11] = L'x';
	d[12] = L'e';
	d[13] = 0;
}

static void ws_39(volatile wchar_t *d)
{
	d[0] = L'V';
	d[1] = L'B';
	d[2] = L'o';
	d[3] = L'x';
	d[4] = L'S';
	d[5] = L'e';
	d[6] = L'r';
	d[7] = L'v';
	d[8] = L'i';
	d[9] = L'c';
	d[10] = L'e';
	d[11] = 0;
}

static void ws_40(volatile wchar_t *d)
{
	d[0] = L'V';
	d[1] = L'B';
	d[2] = L'o';
	d[3] = L'x';
	d[4] = L'G';
	d[5] = L'u';
	d[6] = L'e';
	d[7] = L's';
	d[8] = L't';
	d[9] = 0;
}

static void ws_41(volatile wchar_t *d)
{
	d[0] = L'V';
	d[1] = L'B';
	d[2] = L'o';
	d[3] = L'x';
	d[4] = L'M';
	d[5] = L'o';
	d[6] = L'u';
	d[7] = L's';
	d[8] = L'e';
	d[9] = 0;
}

static void ws_42(volatile wchar_t *d)
{
	d[0] = L'V';
	d[1] = L'M';
	d[2] = L'T';
	d[3] = L'o';
	d[4] = L'o';
	d[5] = L'l';
	d[6] = L's';
	d[7] = 0;
}

static void ws_43(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'm';
	d[2] = L'c';
	d[3] = L'i';
	d[4] = 0;
}

static void ws_44(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'm';
	d[2] = L'h';
	d[3] = L'g';
	d[4] = L'f';
	d[5] = L's';
	d[6] = 0;
}

static void ws_45(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'm';
	d[2] = L'm';
	d[3] = L'o';
	d[4] = L'u';
	d[5] = L's';
	d[6] = L'e';
	d[7] = 0;
}

static void ws_46(volatile wchar_t *d)
{
	d[0] = L'q';
	d[1] = L'e';
	d[2] = L'm';
	d[3] = L'u';
	d[4] = L'-';
	d[5] = L'g';
	d[6] = L'a';
	d[7] = 0;
}

static void cs_47(volatile char *d)
{
	d[0] = 's';
	d[1] = 'b';
	d[2] = 'i';
	d[3] = 'e';
	d[4] = 'd';
	d[5] = 'l';
	d[6] = 'l';
	d[7] = '.';
	d[8] = 'd';
	d[9] = 'l';
	d[10] = 'l';
	d[11] = 0;
}

static void cs_48(volatile char *d)
{
	d[0] = 's';
	d[1] = 'n';
	d[2] = 'x';
	d[3] = 'h';
	d[4] = 'k';
	d[5] = '.';
	d[6] = 'd';
	d[7] = 'l';
	d[8] = 'l';
	d[9] = 0;
}

static void cs_49(volatile char *d)
{
	d[0] = 'c';
	d[1] = 'm';
	d[2] = 'd';
	d[3] = 'v';
	d[4] = 'r';
	d[5] = 't';
	d[6] = '3';
	d[7] = '2';
	d[8] = '.';
	d[9] = 'd';
	d[10] = 'l';
	d[11] = 'l';
	d[12] = 0;
}

static void cs_50(volatile char *d)
{
	d[0] = 'c';
	d[1] = 'm';
	d[2] = 'd';
	d[3] = 'v';
	d[4] = 'r';
	d[5] = 't';
	d[6] = '6';
	d[7] = '4';
	d[8] = '.';
	d[9] = 'd';
	d[10] = 'l';
	d[11] = 'l';
	d[12] = 0;
}

static void ws_51(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'b';
	d[2] = L'o';
	d[3] = L'x';
	d[4] = 0;
}

static void ws_52(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'm';
	d[2] = L'w';
	d[3] = L'a';
	d[4] = L'r';
	d[5] = L'e';
	d[6] = 0;
}

static void ws_53(volatile wchar_t *d)
{
	d[0] = L'q';
	d[1] = L'e';
	d[2] = L'm';
	d[3] = L'u';
	d[4] = 0;
}

static void ws_54(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'i';
	d[2] = L'r';
	d[3] = L't';
	d[4] = L'u';
	d[5] = L'a';
	d[6] = L'l';
	d[7] = L' ';
	d[8] = L'h';
	d[9] = L'd';
	d[10] = 0;
}

static void ws_55(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'i';
	d[2] = L'r';
	d[3] = L't';
	d[4] = L'u';
	d[5] = L'a';
	d[6] = L'l';
	d[7] = L' ';
	d[8] = L'd';
	d[9] = L'i';
	d[10] = L's';
	d[11] = L'k';
	d[12] = 0;
}

static void ws_56(volatile wchar_t *d)
{
	d[0] = L'x';
	d[1] = L'e';
	d[2] = L'n';
	d[3] = 0;
}

static void ws_57(volatile wchar_t *d)
{
	d[0] = L'b';
	d[1] = L'o';
	d[2] = L'c';
	d[3] = L'h';
	d[4] = L's';
	d[5] = 0;
}

static void ws_58(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'i';
	d[2] = L'r';
	d[3] = L't';
	d[4] = L'i';
	d[5] = L'o';
	d[6] = 0;
}

static void ws_59(volatile wchar_t *d)
{
	d[0] = L'v';
	d[1] = L'i';
	d[2] = L'r';
	d[3] = L't';
	d[4] = L'u';
	d[5] = L'a';
	d[6] = L'l';
	d[7] = L'b';
	d[8] = L'o';
	d[9] = L'x';
	d[10] = 0;
}

static void ws_60(volatile wchar_t *d)
{
	d[0] = L'h';
	d[1] = L'y';
	d[2] = L'p';
	d[3] = L'e';
	d[4] = L'r';
	d[5] = L'-';
	d[6] = L'v';
	d[7] = 0;
}

static void ws_61(volatile wchar_t *d)
{
	d[0] = L'q';
	d[1] = L'x';
	d[2] = L'l';
	d[3] = 0;
}

static void ws_62(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'Y';
	d[2] = L'S';
	d[3] = L'T';
	d[4] = L'E';
	d[5] = L'M';
	d[6] = L'\\';
	d[7] = L'C';
	d[8] = L'u';
	d[9] = L'r';
	d[10] = L'r';
	d[11] = L'e';
	d[12] = L'n';
	d[13] = L't';
	d[14] = L'C';
	d[15] = L'o';
	d[16] = L'n';
	d[17] = L't';
	d[18] = L'r';
	d[19] = L'o';
	d[20] = L'l';
	d[21] = L'S';
	d[22] = L'e';
	d[23] = L't';
	d[24] = L'\\';
	d[25] = L'S';
	d[26] = L'e';
	d[27] = L'r';
	d[28] = L'v';
	d[29] = L'i';
	d[30] = L'c';
	d[31] = L'e';
	d[32] = L's';
	d[33] = L'\\';
	d[34] = L'd';
	d[35] = L'i';
	d[36] = L's';
	d[37] = L'k';
	d[38] = L'\\';
	d[39] = L'E';
	d[40] = L'n';
	d[41] = L'u';
	d[42] = L'm';
	d[43] = 0;
}

static void ws_63(volatile wchar_t *d)
{
	d[0] = L'0';
	d[1] = 0;
}

static void ws_64(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'Y';
	d[2] = L'S';
	d[3] = L'T';
	d[4] = L'E';
	d[5] = L'M';
	d[6] = L'\\';
	d[7] = L'C';
	d[8] = L'u';
	d[9] = L'r';
	d[10] = L'r';
	d[11] = L'e';
	d[12] = L'n';
	d[13] = L't';
	d[14] = L'C';
	d[15] = L'o';
	d[16] = L'n';
	d[17] = L't';
	d[18] = L'r';
	d[19] = L'o';
	d[20] = L'l';
	d[21] = L'S';
	d[22] = L'e';
	d[23] = L't';
	d[24] = L'\\';
	d[25] = L'C';
	d[26] = L'o';
	d[27] = L'n';
	d[28] = L't';
	d[29] = L'r';
	d[30] = L'o';
	d[31] = L'l';
	d[32] = L'\\';
	d[33] = L'C';
	d[34] = L'l';
	d[35] = L'a';
	d[36] = L's';
	d[37] = L's';
	d[38] = L'\\';
	d[39] = L'{';
	d[40] = L'4';
	d[41] = L'd';
	d[42] = L'3';
	d[43] = L'6';
	d[44] = L'e';
	d[45] = L'9';
	d[46] = L'6';
	d[47] = L'8';
	d[48] = L'-';
	d[49] = L'e';
	d[50] = L'3';
	d[51] = L'2';
	d[52] = L'5';
	d[53] = L'-';
	d[54] = L'1';
	d[55] = L'1';
	d[56] = L'c';
	d[57] = L'e';
	d[58] = L'-';
	d[59] = L'b';
	d[60] = L'f';
	d[61] = L'c';
	d[62] = L'1';
	d[63] = L'-';
	d[64] = L'0';
	d[65] = L'8';
	d[66] = L'0';
	d[67] = L'0';
	d[68] = L'2';
	d[69] = L'b';
	d[70] = L'e';
	d[71] = L'1';
	d[72] = L'0';
	d[73] = L'3';
	d[74] = L'1';
	d[75] = L'8';
	d[76] = L'}';
	d[77] = L'\\';
	d[78] = L'0';
	d[79] = L'0';
	d[80] = L'0';
	d[81] = L'0';
	d[82] = 0;
}

static void ws_65(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'Y';
	d[2] = L'S';
	d[3] = L'T';
	d[4] = L'E';
	d[5] = L'M';
	d[6] = L'\\';
	d[7] = L'C';
	d[8] = L'u';
	d[9] = L'r';
	d[10] = L'r';
	d[11] = L'e';
	d[12] = L'n';
	d[13] = L't';
	d[14] = L'C';
	d[15] = L'o';
	d[16] = L'n';
	d[17] = L't';
	d[18] = L'r';
	d[19] = L'o';
	d[20] = L'l';
	d[21] = L'S';
	d[22] = L'e';
	d[23] = L't';
	d[24] = L'\\';
	d[25] = L'C';
	d[26] = L'o';
	d[27] = L'n';
	d[28] = L't';
	d[29] = L'r';
	d[30] = L'o';
	d[31] = L'l';
	d[32] = L'\\';
	d[33] = L'C';
	d[34] = L'l';
	d[35] = L'a';
	d[36] = L's';
	d[37] = L's';
	d[38] = L'\\';
	d[39] = L'{';
	d[40] = L'4';
	d[41] = L'd';
	d[42] = L'3';
	d[43] = L'6';
	d[44] = L'e';
	d[45] = L'9';
	d[46] = L'6';
	d[47] = L'8';
	d[48] = L'-';
	d[49] = L'e';
	d[50] = L'3';
	d[51] = L'2';
	d[52] = L'5';
	d[53] = L'-';
	d[54] = L'1';
	d[55] = L'1';
	d[56] = L'c';
	d[57] = L'e';
	d[58] = L'-';
	d[59] = L'b';
	d[60] = L'f';
	d[61] = L'c';
	d[62] = L'1';
	d[63] = L'-';
	d[64] = L'0';
	d[65] = L'8';
	d[66] = L'0';
	d[67] = L'0';
	d[68] = L'2';
	d[69] = L'b';
	d[70] = L'e';
	d[71] = L'1';
	d[72] = L'0';
	d[73] = L'3';
	d[74] = L'1';
	d[75] = L'8';
	d[76] = L'}';
	d[77] = L'\\';
	d[78] = L'0';
	d[79] = L'0';
	d[80] = L'0';
	d[81] = L'1';
	d[82] = 0;
}

static void ws_66(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'Y';
	d[2] = L'S';
	d[3] = L'T';
	d[4] = L'E';
	d[5] = L'M';
	d[6] = L'\\';
	d[7] = L'C';
	d[8] = L'u';
	d[9] = L'r';
	d[10] = L'r';
	d[11] = L'e';
	d[12] = L'n';
	d[13] = L't';
	d[14] = L'C';
	d[15] = L'o';
	d[16] = L'n';
	d[17] = L't';
	d[18] = L'r';
	d[19] = L'o';
	d[20] = L'l';
	d[21] = L'S';
	d[22] = L'e';
	d[23] = L't';
	d[24] = L'\\';
	d[25] = L'C';
	d[26] = L'o';
	d[27] = L'n';
	d[28] = L't';
	d[29] = L'r';
	d[30] = L'o';
	d[31] = L'l';
	d[32] = L'\\';
	d[33] = L'C';
	d[34] = L'l';
	d[35] = L'a';
	d[36] = L's';
	d[37] = L's';
	d[38] = L'\\';
	d[39] = L'{';
	d[40] = L'4';
	d[41] = L'd';
	d[42] = L'3';
	d[43] = L'6';
	d[44] = L'e';
	d[45] = L'9';
	d[46] = L'6';
	d[47] = L'8';
	d[48] = L'-';
	d[49] = L'e';
	d[50] = L'3';
	d[51] = L'2';
	d[52] = L'5';
	d[53] = L'-';
	d[54] = L'1';
	d[55] = L'1';
	d[56] = L'c';
	d[57] = L'e';
	d[58] = L'-';
	d[59] = L'b';
	d[60] = L'f';
	d[61] = L'c';
	d[62] = L'1';
	d[63] = L'-';
	d[64] = L'0';
	d[65] = L'8';
	d[66] = L'0';
	d[67] = L'0';
	d[68] = L'2';
	d[69] = L'b';
	d[70] = L'e';
	d[71] = L'1';
	d[72] = L'0';
	d[73] = L'3';
	d[74] = L'1';
	d[75] = L'8';
	d[76] = L'}';
	d[77] = L'\\';
	d[78] = L'0';
	d[79] = L'0';
	d[80] = L'0';
	d[81] = L'2';
	d[82] = 0;
}

static void ws_67(volatile wchar_t *d)
{
	d[0] = L'S';
	d[1] = L'Y';
	d[2] = L'S';
	d[3] = L'T';
	d[4] = L'E';
	d[5] = L'M';
	d[6] = L'\\';
	d[7] = L'C';
	d[8] = L'u';
	d[9] = L'r';
	d[10] = L'r';
	d[11] = L'e';
	d[12] = L'n';
	d[13] = L't';
	d[14] = L'C';
	d[15] = L'o';
	d[16] = L'n';
	d[17] = L't';
	d[18] = L'r';
	d[19] = L'o';
	d[20] = L'l';
	d[21] = L'S';
	d[22] = L'e';
	d[23] = L't';
	d[24] = L'\\';
	d[25] = L'C';
	d[26] = L'o';
	d[27] = L'n';
	d[28] = L't';
	d[29] = L'r';
	d[30] = L'o';
	d[31] = L'l';
	d[32] = L'\\';
	d[33] = L'C';
	d[34] = L'l';
	d[35] = L'a';
	d[36] = L's';
	d[37] = L's';
	d[38] = L'\\';
	d[39] = L'{';
	d[40] = L'4';
	d[41] = L'd';
	d[42] = L'3';
	d[43] = L'6';
	d[44] = L'e';
	d[45] = L'9';
	d[46] = L'6';
	d[47] = L'8';
	d[48] = L'-';
	d[49] = L'e';
	d[50] = L'3';
	d[51] = L'2';
	d[52] = L'5';
	d[53] = L'-';
	d[54] = L'1';
	d[55] = L'1';
	d[56] = L'c';
	d[57] = L'e';
	d[58] = L'-';
	d[59] = L'b';
	d[60] = L'f';
	d[61] = L'c';
	d[62] = L'1';
	d[63] = L'-';
	d[64] = L'0';
	d[65] = L'8';
	d[66] = L'0';
	d[67] = L'0';
	d[68] = L'2';
	d[69] = L'b';
	d[70] = L'e';
	d[71] = L'1';
	d[72] = L'0';
	d[73] = L'3';
	d[74] = L'1';
	d[75] = L'8';
	d[76] = L'}';
	d[77] = L'\\';
	d[78] = L'0';
	d[79] = L'0';
	d[80] = L'0';
	d[81] = L'3';
	d[82] = 0;
}

static void ws_68(volatile wchar_t *d)
{
	d[0] = L'D';
	d[1] = L'r';
	d[2] = L'i';
	d[3] = L'v';
	d[4] = L'e';
	d[5] = L'r';
	d[6] = L'D';
	d[7] = L'e';
	d[8] = L's';
	d[9] = L'c';
	d[10] = 0;
}


typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

#if defined(_M_X64) || defined(_M_AMD64)
#define IS64 1
#else
#define IS64 0
#endif

 
static u8 *peb_ldr_head()
{
#if IS64
	u8 *peb = (u8 *)__readgsqword(0x60);
	return *(u8 **)(peb + 0x18) + 0x10;
#else
	u8 *peb = (u8 *)__readfsdword(0x30);
	return *(u8 **)(peb + 0x0C) + 0x0C;
#endif
}

#if IS64
#define EXPORT_DIR_OFF 0x88  
typedef u64 ULONG_PTR;
#else
#define EXPORT_DIR_OFF 0x78  
typedef u32 ULONG_PTR;
#endif

static u8 *ldr_entry_base(u8 *cur)
{
#if IS64
	return *(u8 **)(cur + 0x30);
#else
	return *(u8 **)(cur + 0x18);
#endif
}

static u16 ldr_entry_name_len(u8 *cur)
{
#if IS64
	return *(u16 *)(cur + 0x58);
#else
	return *(u16 *)(cur + 0x2C);
#endif
}

static wchar_t *ldr_entry_name_buf(u8 *cur)
{
#if IS64
	return *(wchar_t **)(cur + 0x60);
#else
	return *(wchar_t **)(cur + 0x30);
#endif
}

#define FNV_OFFSET 0x811C9DC5u
#define FNV_PRIME 0x01000193u
 
 
#define H_KERNEL32_DLL 0xA3E6F6C3u
#define H_LOADLIBRARYA 0x4DBC712Fu
#define H_GETTICKCOUNT64 0xB63CA8F7u
#define H_GETSYSTEMINFO 0xB7389886u
#define H_GLOBALMEMORYSTATUSEX 0xC6F1B876u
#define H_CREATETOOLHELP32SNAPSHOT 0x7F8FE695u
#define H_PROCESS32FIRSTW 0xE05D6EE8u
#define H_PROCESS32NEXTW 0xC900195Fu
#define H_CLOSEHANDLE 0x8285ACA5u
#define H_GETSYSTEMFIRMWARETABLE 0xFD9BB259u
#define H_GETSYSTEMMETRICS 0x5BB57373u
#define H_GETLASTINPUTINFO 0xF5B646E5u
#define H_REGOPENKEYEXW 0xF0A608A6u
#define H_REGQUERYVALUEEXW 0xEF3E6846u
#define H_REGCLOSEKEY 0x6B36A56Au
#define H_GETADAPTERSINFO 0xAB6AF843u
#define HKLM_KEY ((void *)(u64)0x80000002ULL)
#define REG_KEY_READ 0x20019u
#define PROVIDER_RSMB 0x52534D42u  
#define PROVIDER_ACPI 0x41435049u  
#define ACPI_TABLE_DSDT 0x54445344u
#define ACPI_TABLE_FACP 0x50434146u

typedef void *(__stdcall *tLoadLibraryA)(const char *);

 
 
 

static u32 fnv_step(u32 h, u8 c)
{
	if (c >= 'A' && c <= 'Z')
		c = (u8)(c + 32);
	return (h ^ c) * FNV_PRIME;
}

static u32 hash_name(const char *s)
{
	u32 h = FNV_OFFSET;
	while (*s)
		h = fnv_step(h, (u8)*s++);
	return h;
}

static u32 hash_wide_n(const wchar_t *w, u32 n)
{
	u32 h = FNV_OFFSET;
	for (u32 i = 0; i < n; i++) {
		wchar_t c = w[i];
		if (c > 0xFF)
			c = '?';
		h = fnv_step(h, (u8)c);
	}
	return h;
}

static void *find_loaded_module_hash(u32 want)
{
	u8 *head = peb_ldr_head();
	u8 *cur = *(u8 **)head;
	while (cur && cur != head) {
		u8 *base = ldr_entry_base(cur);
		u16 len = ldr_entry_name_len(cur);
		wchar_t *buf = ldr_entry_name_buf(cur);
		if (base && len >= 2 && buf && hash_wide_n(buf, len / 2) == want)
			return base;
		cur = *(u8 **)cur;
	}
	return 0;
}

static void *find_export_hash(void *module, u32 want, tLoadLibraryA load, int depth);
static void *find_export_ordinal(void *module, u32 ord, tLoadLibraryA load, int depth);

static void *resolve_forwarder(const char *fwd, tLoadLibraryA load, int depth)
{
	if (!fwd || depth >= 8)
		return 0;
	char dll[64];
	u32 n = 0;
	while (fwd[n] && fwd[n] != '.' && n < 63) {
		dll[n] = fwd[n];
		n++;
	}
	dll[n] = 0;
	const char *fn = fwd + n;
	if (*fn == '.')
		fn++;
	void *mod = find_loaded_module_hash(hash_name(dll));
	if (!mod && load)
		mod = load(dll);
	if (!mod)
		return 0;
	if (*fn == '#') {
		u32 ord = 0;
		fn++;
		while (*fn >= '0' && *fn <= '9')
			ord = ord * 10 + (u32)(*fn++ - '0');
		return find_export_ordinal(mod, ord, load, depth + 1);
	}
	return find_export_hash(mod, hash_name(fn), load, depth + 1);
}

static void *find_export_hash(void *module, u32 want, tLoadLibraryA load, int depth)
{
	if (!module || depth > 8)
		return 0;
	u8 *m = (u8 *)module;
	u32 nt = *(u32 *)(m + 0x3c);
	u32 exp_rva = *(u32 *)(m + nt + EXPORT_DIR_OFF);
	if (!exp_rva)
		return 0;
	u32 exp_size = *(u32 *)(m + nt + EXPORT_DIR_OFF + 4);
	u8 *exp = m + exp_rva;
	u32 nnames = *(u32 *)(exp + 0x18);
	u32 names = *(u32 *)(exp + 0x20);
	u32 funcs = *(u32 *)(exp + 0x1c);
	u32 ords = *(u32 *)(exp + 0x24);
	for (u32 i = 0; i < nnames; i++) {
		const char *nm = (const char *)(m + *(u32 *)(m + names + 4 * i));
		if ((hash_name(nm) & 0x7FFFFFFFu) != (want & 0x7FFFFFFFu))
			continue;
		u32 rva = *(u32 *)(m + funcs + 4 * (u32)*(u16 *)(m + ords + 2 * i));
		if (rva >= exp_rva && rva < exp_rva + exp_size)
			return resolve_forwarder((const char *)(m + rva), load, depth);
		return m + rva;
	}
	return 0;
}

static void *find_export_ordinal(void *module, u32 ord, tLoadLibraryA load, int depth)
{
	if (!module || depth > 8)
		return 0;
	u8 *m = (u8 *)module;
	u32 nt = *(u32 *)(m + 0x3c);
	u32 exp_rva = *(u32 *)(m + nt + EXPORT_DIR_OFF);
	if (!exp_rva)
		return 0;
	u32 exp_size = *(u32 *)(m + nt + EXPORT_DIR_OFF + 4);
	u8 *exp = m + exp_rva;
	u32 nfuncs = *(u32 *)(exp + 0x14);
	u32 base = *(u32 *)(exp + 0x10);
	u32 funcs = *(u32 *)(exp + 0x1c);
	if (ord < base || ord - base >= nfuncs)
		return 0;
	u32 rva = *(u32 *)(m + funcs + 4 * (ord - base));
	if (!rva)
		return 0;
	if (rva >= exp_rva && rva < exp_rva + exp_size)
		return resolve_forwarder((const char *)(m + rva), load, depth);
	return m + rva;
}

 
 
 

typedef struct {
	u16 wProcessorArchitecture;
	u16 wReserved;
	u32 dwPageSize;
	void *lpMinimumApplicationAddress;
	void *lpMaximumApplicationAddress;
	ULONG_PTR dwActiveProcessorMask;
	u32 dwNumberOfProcessors;
	u32 dwProcessorType;
	u32 dwAllocationGranularity;
	u16 wProcessorLevel;
	u16 wProcessorRevision;
} SYSTEM_INFO_VM;

typedef struct {
	u32 dwLength;
	u32 dwMemoryLoad;
	u64 ullTotalPhys;
	u64 ullAvailPhys;
	u64 ullTotalPageFile;
	u64 ullAvailPageFile;
	u64 ullTotalVirtual;
	u64 ullAvailVirtual;
	u64 ullAvailExtendedVirtual;
} MEMORYSTATUSEX_VM;

typedef struct {
	u32 dwSize;
	u32 cntUsage;
	u32 th32ProcessID;
	ULONG_PTR th32DefaultHeapID;
	u32 th32ModuleID;
	u32 cntThreads;
	u32 th32ParentProcessID;
	long pcPriClassBase;
	u32 dwFlags;
	wchar_t szExeFile[260];
} PROCESSENTRY32W_VM;

typedef struct IP_ADDR_STRING_VM {
	struct IP_ADDR_STRING_VM *Next;
	char IpAddress[16];
	char IpMask[16];
	u32 Context;
} IP_ADDR_STRING_VM;

typedef struct IP_ADAPTER_INFO_VM {
	struct IP_ADAPTER_INFO_VM *Next;
	u32 ComboIndex;
	char AdapterName[260];
	char Description[132];
	u32 AddressLength;
	u8 Address[8];
	u32 Index;
	u32 Type;
	u32 DhcpEnabled;
	IP_ADDR_STRING_VM *CurrentIpAddress;
	IP_ADDR_STRING_VM IpAddressList;
	IP_ADDR_STRING_VM GatewayList;
	IP_ADDR_STRING_VM DhcpServer;
	int HaveWins;
	IP_ADDR_STRING_VM PrimaryWinsServer;
	IP_ADDR_STRING_VM SecondaryWinsServer;
	long LeaseObtained;
	long LeaseExpires;
} IP_ADAPTER_INFO_VM;

typedef struct {
	u32 cbSize;
	u32 dwTime;
} LASTINPUTINFO_VM;

typedef struct {
	void *kernel32;
	void *user32;
	void *advapi32;
	void *iphlpapi;
	tLoadLibraryA load;
	u64 (__stdcall *GetTickCount64)(void);
	void (__stdcall *GetSystemInfo)(void *);
	int (__stdcall *GlobalMemoryStatusEx)(void *);
	void *(__stdcall *CreateToolhelp32Snapshot)(u32, u32);
	int (__stdcall *Process32FirstW)(void *, void *);
	int (__stdcall *Process32NextW)(void *, void *);
	int (__stdcall *CloseHandle)(void *);
	u32 (__stdcall *GetSystemFirmwareTable)(u32, u32, void *, u32);
	u32 (__stdcall *GetAdaptersInfo)(void *, u32 *);
	int (__stdcall *GetSystemMetrics)(int);
	int (__stdcall *GetLastInputInfo)(void *);
	long (__stdcall *RegOpenKeyExW)(void *, const wchar_t *, u32, u32, void **);
	long (__stdcall *RegQueryValueExW)(void *, const wchar_t *, u32 *, u32 *, u8 *, u32 *);
	long (__stdcall *RegCloseKey)(void *);
} VM_API;

static void *load_module(VM_API *A, const char *name)
{
	void *m = find_loaded_module_hash(hash_name(name));
	if (!m && A->load)
		m = A->load(name);
	return m;
}

 
static void resolve_api(VM_API *A)
{
	if (A->kernel32)
		return;
	A->kernel32 = find_loaded_module_hash(H_KERNEL32_DLL);
	if (!A->kernel32)
		return;
	A->load = (tLoadLibraryA)find_export_hash(A->kernel32, H_LOADLIBRARYA, 0, 0);
	A->GetTickCount64 = (u64(__stdcall *)(void))find_export_hash(A->kernel32, H_GETTICKCOUNT64, A->load, 0);
	A->GetSystemInfo = (void(__stdcall *)(void *))find_export_hash(A->kernel32, H_GETSYSTEMINFO, A->load, 0);
	A->GlobalMemoryStatusEx = (int(__stdcall *)(void *))find_export_hash(A->kernel32, H_GLOBALMEMORYSTATUSEX, A->load, 0);
	A->CreateToolhelp32Snapshot = (void *(__stdcall *)(u32, u32))find_export_hash(A->kernel32, H_CREATETOOLHELP32SNAPSHOT, A->load, 0);
	A->Process32FirstW = (int(__stdcall *)(void *, void *))find_export_hash(A->kernel32, H_PROCESS32FIRSTW, A->load, 0);
	A->Process32NextW = (int(__stdcall *)(void *, void *))find_export_hash(A->kernel32, H_PROCESS32NEXTW, A->load, 0);
	A->CloseHandle = (int(__stdcall *)(void *))find_export_hash(A->kernel32, H_CLOSEHANDLE, A->load, 0);
	A->GetSystemFirmwareTable = (u32(__stdcall *)(u32, u32, void *, u32))find_export_hash(A->kernel32, H_GETSYSTEMFIRMWARETABLE, A->load, 0);

	char m_user32[] = { 'u','s','e','r','3','2','.','d','l','l',0 };
	char m_advapi32[] = { 'a','d','v','a','p','i','3','2','.','d','l','l',0 };
	char m_iphlpapi[] = { 'i','p','h','l','p','a','p','i','.','d','l','l',0 };
	A->user32 = load_module(A, m_user32);
	if (A->user32) {
		A->GetSystemMetrics = (int(__stdcall *)(int))find_export_hash(A->user32, H_GETSYSTEMMETRICS, A->load, 0);
		A->GetLastInputInfo = (int(__stdcall *)(void *))find_export_hash(A->user32, H_GETLASTINPUTINFO, A->load, 0);
	}

	A->advapi32 = load_module(A, m_advapi32);
	if (A->advapi32) {
		A->RegOpenKeyExW = (long(__stdcall *)(void *, const wchar_t *, u32, u32, void **))find_export_hash(A->advapi32, H_REGOPENKEYEXW, A->load, 0);
		A->RegQueryValueExW = (long(__stdcall *)(void *, const wchar_t *, u32 *, u32 *, u8 *, u32 *))find_export_hash(A->advapi32, H_REGQUERYVALUEEXW, A->load, 0);
		A->RegCloseKey = (long(__stdcall *)(void *))find_export_hash(A->advapi32, H_REGCLOSEKEY, A->load, 0);
	}

	A->iphlpapi = load_module(A, m_iphlpapi);
	if (A->iphlpapi)
		A->GetAdaptersInfo = (u32(__stdcall *)(void *, u32 *))find_export_hash(A->iphlpapi, H_GETADAPTERSINFO, A->load, 0);
}

 
 
 

static char lower_a(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static wchar_t lower_w(wchar_t c)
{
	return (c >= 'A' && c <= 'Z') ? (wchar_t)(c + 32) : c;
}

static int acontains(const char *hay, const char *needle)
{
	if (!hay || !needle || !*needle)
		return 0;
	for (u32 i = 0; hay[i]; i++) {
		u32 j = 0;
		while (needle[j] && lower_a(hay[i + j]) == lower_a(needle[j]))
			j++;
		if (!needle[j])
			return 1;
	}
	return 0;
}

static int wcontains(const wchar_t *hay, const wchar_t *needle)
{
	if (!hay || !needle || !*needle)
		return 0;
	for (u32 i = 0; hay[i]; i++) {
		u32 j = 0;
		while (needle[j] && lower_w(hay[i + j]) == lower_w(needle[j]))
			j++;
		if (!needle[j])
			return 1;
	}
	return 0;
}

static int weq_ci(const wchar_t *a, const wchar_t *b)
{
	if (!a || !b)
		return 0;
	u32 i = 0;
	for (; a[i] && b[i]; i++)
		if (lower_w(a[i]) != lower_w(b[i]))
			return 0;
	return a[i] == b[i];
}

static int wcontains_any(const wchar_t *s, const wchar_t *const *list, u32 n)
{
	for (u32 i = 0; i < n; i++)
		if (wcontains(s, list[i]))
			return 1;
	return 0;
}

 
 
 

static int reg_open(VM_API *A, void *hkey, const wchar_t *path, void **out)
{
	if (!A->RegOpenKeyExW)
		return 0;
	void *h = 0;
	if (A->RegOpenKeyExW(hkey, path, 0, REG_KEY_READ, &h) != 0)
		return 0;
	*out = h;
	return 1;
}

static int reg_exists(VM_API *A, void *hkey, const wchar_t *path)
{
	void *h = 0;
	if (!reg_open(A, hkey, path, &h))
		return 0;
	A->RegCloseKey(h);
	return 1;
}

static int reg_string(VM_API *A, void *hkey, const wchar_t *path, const wchar_t *value,
                      wchar_t *buf, u32 cch)
{
	if (!A->RegQueryValueExW || !cch)
		return 0;
	void *h = 0;
	if (!reg_open(A, hkey, path, &h))
		return 0;
	u32 type = 0;
	u32 size = cch * sizeof(wchar_t);
	int ok = 0;
	if (A->RegQueryValueExW(h, value, 0, &type, (u8 *)buf, &size) == 0 &&
	    (type == 1 || type == 2 || type == 7) && size >= sizeof(wchar_t)) {
		buf[cch - 1] = 0;
		ok = 1;
	}
	A->RegCloseKey(h);
	return ok;
}

 
 
 

typedef struct {
	u32 hypervisor;  
	u32 vendor;      
	u32 leaf_max;
	u32 hv_leaf_max;
	u32 hv_interface;  
} CPUID_INFO;

static int vendor_is(const char *v, const char *want)
{
	char pad[12];
	for (u32 i = 0; i < 12; i++)
		pad[i] = 0;
	for (u32 i = 0; i < 12 && want[i]; i++)
		pad[i] = want[i];
	for (u32 i = 0; i < 12; i++)
		if (v[i] != pad[i])
			return 0;
	return 1;
}

static void read_cpuid(CPUID_INFO *ci)
{	char nb0[13];
	char nb1[13];
	char nb2[10];
	char nb3[13];
	char nb4[13];
	char nb5[13];
	char nb6[11];

	int r[4];
	ci->hypervisor = 0;
	ci->vendor = 0;
	ci->leaf_max = 0;
	ci->hv_leaf_max = 0;
	ci->hv_interface = 0;
	__cpuid(r, 0);
	ci->leaf_max = (u32)r[0];
	__cpuid(r, 1);
	if ((u32)r[2] & 0x80000000u)
		ci->hypervisor = 1;
	 
	 
	if (!ci->hypervisor && ci->leaf_max < 0x40000000u)
		return;
	__cpuid(r, 0x40000000);
	u32 d[3] = { (u32)r[1], (u32)r[2], (u32)r[3] };
	char v[13];
	for (u32 i = 0; i < 12; i++)
		v[i] = ((const char *)d)[i];
	v[12] = 0;
	ci->hv_leaf_max = (u32)r[0];
	if (vendor_is(v, (cs_0(nb0), nb0)))
		ci->vendor = ANTI_VM_HV_VMWARE;
	else if (vendor_is(v, (cs_1(nb1), nb1)))
		ci->vendor = ANTI_VM_HV_VBOX;
	else if (vendor_is(v, (cs_2(nb2), nb2)))
		ci->vendor = ANTI_VM_HV_KVM;
	else if (vendor_is(v, (cs_3(nb3), nb3)))
		ci->vendor = ANTI_VM_HV_TCG;
	else if (vendor_is(v, (cs_4(nb4), nb4)))
		ci->vendor = ANTI_VM_HV_MICROSOFT;
	else if (vendor_is(v, (cs_5(nb5), nb5)))
		ci->vendor = ANTI_VM_HV_XEN;
	else if (vendor_is(v, (cs_6(nb6), nb6)))
		ci->vendor = ANTI_VM_HV_PARALLELS;
	__cpuid(r, 0x40000001);
	if ((u32)r[0] == 0x31237648u)  
		ci->hv_interface = 1;
}

 
 
 

static u32 vm_vendor_from_ascii(const char *s)
{	char nb0[7];
	char nb1[11];
	char nb2[8];
	char nb3[5];
	char nb4[5];
	char nb5[4];
	char nb6[8];
	char nb7[6];
	char nb8[4];
	char nb9[10];
	char nb10[5];
	char nb11[16];
	char nb12[8];
	char nb13[13];
	char nb14[6];

	if (!s)
		return 0;
	if (acontains(s, (cs_7(nb0), nb0)))
		return ANTI_VM_HV_VMWARE;
	if (acontains(s, (cs_8(nb1), nb1)) || acontains(s, (cs_9(nb2), nb2)) || acontains(s, (cs_10(nb3), nb3)))
		return ANTI_VM_HV_VBOX;
	if (acontains(s, (cs_11(nb4), nb4)) || acontains(s, (cs_12(nb5), nb5)) || acontains(s, (cs_13(nb6), nb6)) ||
	    acontains(s, (cs_14(nb7), nb7)))
		return ANTI_VM_HV_KVM;
	if (acontains(s, (cs_15(nb8), nb8)))
		return ANTI_VM_HV_XEN;
	if (acontains(s, (cs_16(nb9), nb9)) || acontains(s, (cs_17(nb10), nb10)))
		return ANTI_VM_HV_PARALLELS;
	if (acontains(s, (cs_18(nb11), nb11)) || acontains(s, (cs_19(nb12), nb12)) ||
	    acontains(s, (cs_20(nb13), nb13)))
		return ANTI_VM_HV_MICROSOFT;
	if (acontains(s, (cs_21(nb14), nb14)))
		return ANTI_VM_HV_KVM;
	return 0;
}

static const char *smbios_string(const u8 *p, u32 len, u32 index)
{
	if (index < 1)
		return 0;
	const char *s = (const char *)p + len;
	for (u32 i = 1; i < index; i++) {
		if (!*s)
			return 0;
		while (*s)
			s++;
		s++;
	}
	if (!*s)
		return 0;
	return s;
}

static u32 smbios_vm_vendor(VM_API *A)
{
	if (!A->GetSystemFirmwareTable)
		return 0;
	u8 buf[8192];  
	u32 need = A->GetSystemFirmwareTable(PROVIDER_RSMB, 0, 0, 0);
	if (!need || need > sizeof(buf))
		return 0;
	u32 got = A->GetSystemFirmwareTable(PROVIDER_RSMB, 0, buf, need);
	if (!got || got > sizeof(buf))
		return 0;
	u32 vendor = 0;
	const u8 *p = buf;
	const u8 *end = buf + got;
	while (p + 4 <= end) {
		u8 type = p[0];
		u8 len = p[1];
		if (type == 127 || len < 4)
			break;
		if (p == buf && type != 0)  
			break;
		if (type == 0 || type == 1 || type == 2) {
			vendor |= vm_vendor_from_ascii(smbios_string(p, len, 1));
			vendor |= vm_vendor_from_ascii(smbios_string(p, len, 2));
			if (type == 1)
				vendor |= vm_vendor_from_ascii(smbios_string(p, len, 3));
		}
		const u8 *q = p + len;
		while (q + 1 < end && !(q[0] == 0 && q[1] == 0))
			q++;
		q += 2;
		if (q >= end)
			break;
		p = q;
	}
	return vendor;
}

static u32 vm_vendor_from_wide(const wchar_t *s)
{
	if (!s)
		return 0;
	char a[256];
	u32 i = 0;
	for (; s[i] && i < 255; i++)
		a[i] = (s[i] < 0x80) ? (char)s[i] : '?';
	a[i] = 0;
	return vm_vendor_from_ascii(a);
}

 
 
static u32 registry_bios_vendor(VM_API *A)
{	wchar_t wb0[19];
	wchar_t wb1[18];
	wchar_t wb2[11];
	wchar_t wb3[12];
	wchar_t wb4[22];
	wchar_t wb5[33];

	if (!A->RegQueryValueExW)
		return 0;
	const wchar_t *values[5] = { (ws_22(wb0), wb0), (ws_23(wb1), wb1),
	                             (ws_24(wb2), wb2), (ws_25(wb3), wb3),
	                             (ws_26(wb4), wb4) };
	wchar_t buf[512];
	u32 vendor = 0;
	for (u32 i = 0; i < 5; i++)
		if (reg_string(A, HKLM_KEY, (ws_27(wb5), wb5),
		               values[i], buf, 512))
			vendor |= vm_vendor_from_wide(buf);
	return vendor;
}

static u32 acpi_vm_vendor(VM_API *A)
{
	if (!A->GetSystemFirmwareTable)
		return 0;
	u8 buf[4096];
	u32 vendor = 0;
	for (u32 i = 0; i < 2; i++) {
		u32 table = i ? ACPI_TABLE_FACP : ACPI_TABLE_DSDT;
		u32 got = A->GetSystemFirmwareTable(PROVIDER_ACPI, table, buf, sizeof(buf));
		if (got < 36 || got > sizeof(buf))
			continue;
		char id[7];
		for (u32 j = 0; j < 6; j++)
			id[j] = (char)buf[10 + j];  
		id[6] = 0;
		vendor |= vm_vendor_from_ascii(id);
	}
	return vendor;
}

static u32 firmware_vm_vendor(VM_API *A)
{
	return smbios_vm_vendor(A) | acpi_vm_vendor(A) | registry_bios_vendor(A);
}

 
 
 

static u32 registry_family(VM_API *A, u32 *hv_guest)
{	wchar_t wb0[35];
	wchar_t wb1[43];
	wchar_t wb2[52];
	wchar_t wb3[52];
	wchar_t wb4[9];

	wchar_t buf[512];
	u32 w = 0;
	if (reg_exists(A, HKLM_KEY, (ws_28(wb0), wb0)))
		w = 4;
	if (reg_exists(A, HKLM_KEY, (ws_29(wb1), wb1)))
		w = 4;
	if (reg_exists(A, HKLM_KEY, (ws_30(wb2), wb2))) {
		*hv_guest = 1;
		w = 4;
	}
	if (reg_string(A, HKLM_KEY,
	               (ws_30(wb3), wb3),
	               (ws_31(wb4), wb4), buf, 512)) {
		*hv_guest = 1;
		w = 4;
	}
	return w;
}

static int process_running(VM_API *A, const wchar_t *const *names, u32 count)
{
	if (!A->CreateToolhelp32Snapshot || !A->Process32FirstW ||
	    !A->Process32NextW || !A->CloseHandle)
		return 0;
	void *snap = A->CreateToolhelp32Snapshot(0x2, 0);  
	if (!snap || snap == (void *)(u64)-1)
		return 0;
	int hit = 0;
	PROCESSENTRY32W_VM pe;
	pe.dwSize = sizeof(pe);
	if (A->Process32FirstW(snap, &pe)) {
		do {
			for (u32 i = 0; i < count; i++) {
				if (weq_ci(pe.szExeFile, names[i])) {
					hit = 1;
					break;
				}
			}
			if (hit)
				break;
		} while (A->Process32NextW(snap, &pe));
	}
	A->CloseHandle(snap);
	return hit;
}

static int service_key_exists(VM_API *A, const wchar_t *name)
{	wchar_t wb0[35];

	const wchar_t *prefix = (ws_32(wb0), wb0);
	wchar_t path[192];
	u32 n = 0;
	while (prefix[n] && n < 190) {
		path[n] = prefix[n];
		n++;
	}
	for (u32 i = 0; name[i] && n < 190; i++)
		path[n++] = name[i];
	path[n] = 0;
	return reg_exists(A, HKLM_KEY, path);
}

static u32 service_family(VM_API *A)
{	wchar_t wb0[16];
	wchar_t wb1[13];
	wchar_t wb2[13];
	wchar_t wb3[12];
	wchar_t wb4[16];
	wchar_t wb5[14];
	wchar_t wb6[12];
	wchar_t wb7[10];
	wchar_t wb8[10];
	wchar_t wb9[8];
	wchar_t wb10[5];
	wchar_t wb11[7];
	wchar_t wb12[8];
	wchar_t wb13[8];

	const wchar_t *procs[6] = { (ws_33(wb0), wb0), (ws_34(wb1), wb1),
	                            (ws_35(wb2), wb2),    (ws_36(wb3), wb3),
	                            (ws_37(wb4), wb4), (ws_38(wb5), wb5) };
	if (process_running(A, procs, 6))
		return 4;
	const wchar_t *svcs[8] = { (ws_39(wb6), wb6), (ws_40(wb7), wb7), (ws_41(wb8), wb8),
	                           (ws_42(wb9), wb9),     (ws_43(wb10), wb10),      (ws_44(wb11), wb11),
	                           (ws_45(wb12), wb12),     (ws_46(wb13), wb13) };
	for (u32 i = 0; i < 8; i++)
		if (service_key_exists(A, svcs[i]))
			return 4;
	return 0;
}

 
 
 

static u32 sandbox_dll_family(void)
{	char nb0[12];
	char nb1[10];
	char nb2[13];
	char nb3[13];

	const char *names[4] = { (cs_47(nb0), nb0), (cs_48(nb1), nb1), (cs_49(nb2), nb2),
	                         (cs_50(nb3), nb3) };
	u32 wants[4];
	for (u32 i = 0; i < 4; i++)
		wants[i] = hash_name(names[i]);
	u8 *head = peb_ldr_head();
	u8 *cur = *(u8 **)head;
	while (cur && cur != head) {
		u16 len = ldr_entry_name_len(cur);
		wchar_t *buf = ldr_entry_name_buf(cur);
		if (len >= 2 && buf) {
			u32 h = hash_wide_n(buf, len / 2);
			for (u32 i = 0; i < 4; i++)
				if (h == wants[i])
					return 6;
		}
		cur = *(u8 **)cur;
	}
	return 0;
}

static u32 mac_family(VM_API *A)
{
	if (!A->GetAdaptersInfo)
		return 0;
	u8 buf[16384];  
	u32 size = sizeof(buf);
	if (A->GetAdaptersInfo(buf, &size) != 0)
		return 0;
	IP_ADAPTER_INFO_VM *a = (IP_ADAPTER_INFO_VM *)buf;
	for (u32 guard = 0; a && guard < 64; guard++) {
		if (a->AddressLength >= 3) {
			const u8 *m = a->Address;
			u32 oui = ((u32)m[0] << 16) | ((u32)m[1] << 8) | m[2];
			 
			if (oui == 0x000C29 || oui == 0x005056 || oui == 0x000569 ||
			    oui == 0x001C14 || oui == 0x080027 || oui == 0x525400 ||
			    oui == 0x00155D || oui == 0x00163E || oui == 0x001C42)
				return 3;
		}
		a = a->Next;
	}
	return 0;
}

static u32 disk_gpu_family(VM_API *A)
{	wchar_t wb0[5];
	wchar_t wb1[7];
	wchar_t wb2[5];
	wchar_t wb3[11];
	wchar_t wb4[13];
	wchar_t wb5[4];
	wchar_t wb6[6];
	wchar_t wb7[7];
	wchar_t wb8[7];
	wchar_t wb9[11];
	wchar_t wb10[5];
	wchar_t wb11[8];
	wchar_t wb12[4];
	wchar_t wb13[6];
	wchar_t wb14[5];
	wchar_t wb15[7];
	wchar_t wb16[44];
	wchar_t wb17[2];
	wchar_t wb18[83];
	wchar_t wb19[83];
	wchar_t wb20[83];
	wchar_t wb21[83];
	wchar_t wb22[11];

	const wchar_t *disk_bad[8] = { (ws_51(wb0), wb0),     (ws_52(wb1), wb1), (ws_53(wb2), wb2), (ws_54(wb3), wb3),
	                              (ws_55(wb4), wb4), (ws_56(wb5), wb5), (ws_57(wb6), wb6), (ws_58(wb7), wb7) };
	const wchar_t *gpu_bad[8] = { (ws_52(wb8), wb8), (ws_59(wb9), wb9), (ws_51(wb10), wb10), (ws_60(wb11), wb11),
	                             (ws_61(wb12), wb12),    (ws_57(wb13), wb13),      (ws_53(wb14), wb14), (ws_58(wb15), wb15) };
	wchar_t buf[512];
	if (reg_string(A, HKLM_KEY, (ws_62(wb16), wb16),
	               (ws_63(wb17), wb17), buf, 512) &&
	    wcontains_any(buf, disk_bad, 8))
		return 3;
	const wchar_t *gpu_keys[4] = {
		(ws_64(wb18), wb18),
		(ws_65(wb19), wb19),
		(ws_66(wb20), wb20),
		(ws_67(wb21), wb21)
	};
	for (u32 i = 0; i < 4; i++)
		if (reg_string(A, HKLM_KEY, gpu_keys[i], (ws_68(wb22), wb22), buf, 512) &&
		    wcontains_any(buf, gpu_bad, 8))
			return 3;
	return 0;
}

 
 
 

static u32 hw_size_family(VM_API *A)
{
	u32 w = 0;
	if (A->GetSystemInfo) {
		SYSTEM_INFO_VM si;
		A->GetSystemInfo(&si);
		if (si.dwNumberOfProcessors <= 1)
			w = 2;
		else if (si.dwNumberOfProcessors <= 2)
			w = 1;
	}
	if (A->GlobalMemoryStatusEx) {
		MEMORYSTATUSEX_VM ms;
		ms.dwLength = sizeof(ms);
		ms.dwMemoryLoad = 0;
		if (A->GlobalMemoryStatusEx(&ms) && ms.ullTotalPhys) {
			if (ms.ullTotalPhys <= (2ULL << 30))
				w = 2;
			else if (ms.ullTotalPhys <= (4ULL << 30) && w < 1)
				w = 1;
		}
	}
	return w;
}

static int no_user_interaction(VM_API *A, u32 tick)
{
	if (!A->GetLastInputInfo || !tick)
		return 0;
	LASTINPUTINFO_VM lii;
	lii.cbSize = sizeof(lii);
	lii.dwTime = 0;
	if (!A->GetLastInputInfo(&lii))
		return 0;
	u32 idle = tick - lii.dwTime;
	return idle + 5000u >= tick;
}

static int small_screen(VM_API *A)
{
	if (!A->GetSystemMetrics)
		return 0;
	int cx = A->GetSystemMetrics(0);  
	int cy = A->GetSystemMetrics(1);  
	return cx > 0 && cy > 0 && cx <= 1024 && cy <= 768;
}

 
 
 

static void zero_result(ANTI_VM_RESULT *r)
{
	u8 *p = (u8 *)r;
	for (u32 i = 0; i < sizeof(*r); i++)
		p[i] = 0;
}

 
static void gate_combo_signals(ANTI_VM_RESULT *r)
{
	u32 combo = 0;
	if (r->family[ANTI_VM_FAM_HW_SIZE])
		combo++;
	if (r->family[ANTI_VM_FAM_SCREEN])
		combo++;
	if (r->family[ANTI_VM_FAM_INTERACTION])
		combo++;
	if (combo >= 2)
		return;
	r->family[ANTI_VM_FAM_HW_SIZE] = 0;
	r->family[ANTI_VM_FAM_SCREEN] = 0;
	r->family[ANTI_VM_FAM_INTERACTION] = 0;
}

static int default_whitelist(const ANTI_VM_RESULT *r, u32 hv_vendor,
                             int hv_guest_key, int firmware_vm)
{
	if (r->hard)
		return 0;
	 
	 
	 
	if ((hv_vendor & ANTI_VM_HV_MICROSOFT) && !hv_guest_key && !firmware_vm)
		return 1;
	return 0;
}

u32 anti_vm_score(ANTI_VM_RESULT *out)
{
	ANTI_VM_RESULT r;
	zero_result(&r);
	 
	VM_API api;
	u8 *ap = (u8 *)&api;
	for (u32 i = 0; i < sizeof(api); i++)
		ap[i] = 0;
	resolve_api(&api);

	CPUID_INFO ci;
	read_cpuid(&ci);
	r.hv_vendor = ci.vendor;
	if (ci.hypervisor)
		r.flags |= ANTI_VM_FLAG_HYPERVISOR;
	if (ci.hv_interface)
		r.flags |= ANTI_VM_FLAG_HV_INTERFACE;

	 
	u32 w = 0;
	if (ci.hypervisor)
		w = 2;
	if (ci.vendor)
		w = 5;
	r.family[ANTI_VM_FAM_CPUID] = w;

	 
	u32 fw = firmware_vm_vendor(&api);
	u32 fw_w = 0;
	if (fw) {
		fw_w = 4;
		if (fw & ci.vendor)
			fw_w = 5;  
		r.flags |= ANTI_VM_FLAG_FIRMWARE_VM;
	}
	r.family[ANTI_VM_FAM_FIRMWARE] = fw_w;

	u32 hv_guest = 0;
	r.family[ANTI_VM_FAM_REGISTRY] = registry_family(&api, &hv_guest);
	if (hv_guest)
		r.flags |= ANTI_VM_FLAG_HV_GUEST_KEY;
	r.family[ANTI_VM_FAM_SERVICE] = service_family(&api);
	r.family[ANTI_VM_FAM_SANDBOX_DLL] = sandbox_dll_family();
	r.family[ANTI_VM_FAM_MAC] = mac_family(&api);
	r.family[ANTI_VM_FAM_DISK_GPU] = disk_gpu_family(&api);
	r.family[ANTI_VM_FAM_HW_SIZE] = hw_size_family(&api);

	u64 uptime = api.GetTickCount64 ? api.GetTickCount64() : 0;
	if (uptime && uptime < 10ULL * 60ULL * 1000ULL)
		r.family[ANTI_VM_FAM_UPTIME] = 1;
	if (no_user_interaction(&api, (u32)(uptime & 0xFFFFFFFFu)))
		r.family[ANTI_VM_FAM_INTERACTION] = 1;
	if (small_screen(&api))
		r.family[ANTI_VM_FAM_SCREEN] = 1;

	 
	gate_combo_signals(&r);

	u32 total = 0;
	u32 families = 0;
	for (u32 i = 0; i < ANTI_VM_FAM_COUNT; i++) {
		total += r.family[i];
		if (r.family[i])
			families++;
	}
	r.score = total;
	r.families = families;
	r.hard = r.family[ANTI_VM_FAM_SANDBOX_DLL] ? 1 : 0;

	int wl = default_whitelist(&r, ci.vendor,
	                           (r.flags & ANTI_VM_FLAG_HV_GUEST_KEY) != 0,
	                           (r.flags & ANTI_VM_FLAG_FIRMWARE_VM) != 0);
	r.whitelisted = wl ? 1 : 0;
	if (out)
		*out = r;
	return total;
}

int anti_vm_should_act(void)
{
	ANTI_VM_RESULT r;
	anti_vm_score(&r);
	if (r.hard)
		return 1;  
	if (r.whitelisted)
		return 0;
	return (r.score >= ANTI_VM_THRESHOLD && r.families >= ANTI_VM_MIN_FAMILIES) ? 1 : 0;
}
