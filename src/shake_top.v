module shake_top
(
  input                     clk_i,              //system clock
  input                     rst_ni,             //system reset, active low
  input   [2:0]             mode_i,             //mode selection
  input                     start_i,            //start of SHAKE process, 1 clock pulse
  input   [63:0]            din_i,              //data input
  input                     din_valid_i,        //data input valid signal
  input                     last_din_i,         //last data input
  input   [3:0]             last_din_byte_i,    //byte length of last data input, 0 to 8
  input                     dout_ready_i,       //signal to request output data
  input                     sha3_hold,          //hold signal to pause internal state machine
  
  output  [1343:0]          dout_full_o,        //full R-bit output (1344 bits for SHAKE128, use high R bits for other modes)
  output                    dout_full_valid_o   //full output valid signal
);

// Mode definitions
localparam  MODE_SHAKE128 = 3'b000;
localparam  MODE_SHAKE256 = 3'b001;
localparam  MODE_SHA3_256 = 3'b010;
localparam  MODE_SHA3_512 = 3'b011;
localparam  MODE_SHA3_224 = 3'b100;
localparam  MODE_SHA3_384 = 3'b101;


// Delimiters
localparam  DELIMITER_SHAKE = 8'h1F;  // For SHAKE128/256
localparam  DELIMITER_SHA3  = 8'h06;  // For SHA3-256/512
// Rate parameters in bytes
localparam  RATE_SHAKE128 = 168;  // 1344 bits
localparam  RATE_SHAKE256 = 136;  // 1088 bits  
localparam  RATE_SHA3_256 = 136;  // 1088 bits 
localparam  RATE_SHA3_512 = 72;   // 576 bits
localparam  RATE_SHA3_224 = 144;  // 1088 bits (same as SHAKE256)
localparam  RATE_SHA3_384 = 104;   // 576 bits

//state parameter
localparam  S_IDLE      = 3'd0;
localparam  S_ABSORB    = 3'd1;
localparam  S_FULL      = 3'd2;
localparam  S_APPEND    = 3'd3;
localparam  S_LAST_FULL = 3'd4;
localparam  S_SQUEEZE   = 3'd5;

reg     [2:0]   state, nstate;
reg             last_data;
reg             first_append;
reg     [3:0]   last_din_byte;
reg     [2:0]   mode_reg;  // Registered mode signal

// 内部信号替代移除的端�?
wire            din_ready_o;    // 内部din_ready信号
wire    [63:0]  dout_o;         // 内部64位输出信�?
wire            dout_valid_o;   // 内部输出有效信号


wire            buf_overflow;
wire    [63:0]  sampled_din;
reg     [63:0]  last_sampled_din;
wire            buf_en;
reg     [7:0]   byte_cnt;
wire    [7:0]   byte_cnt_next;
reg     [7:0]   rate_bytes;  // Current rate in bytes
wire    [7:0]   delimiter;   // Current delimiter

reg             dout_buf_available;
wire            last_dout_buf;
reg     [8:0]   output_cnt;  // Counter for SHA3 output words

reg     [1343:0]  data_buf;   // Max size for SHAKE128 (168*8 - 1)

wire                keccak_start;
wire                keccak_squeeze;
wire                keccak_ready;
reg     [1599:0]    keccak_state_in;  // æ"¹ä¸ºregç±»åž�?
wire    [1599:0]    keccak_state_out;

// Mode-dependent parameters
always @(*) begin
  case(mode_reg)
    MODE_SHAKE128: rate_bytes = RATE_SHAKE128;
    MODE_SHAKE256: rate_bytes = RATE_SHAKE256;
    MODE_SHA3_256: rate_bytes = RATE_SHA3_256;
    MODE_SHA3_512: rate_bytes = RATE_SHA3_512;
    MODE_SHA3_224: rate_bytes = RATE_SHA3_224;
    MODE_SHA3_384: rate_bytes = RATE_SHA3_384;
    default:       rate_bytes = RATE_SHAKE256;
  endcase
end
// Delimiter selection
assign delimiter = (mode_reg == MODE_SHAKE128 || mode_reg == MODE_SHAKE256) ? 
                   DELIMITER_SHAKE : DELIMITER_SHA3;


always @(posedge clk_i)
if(!rst_ni) begin
  mode_reg <= MODE_SHAKE256;  // Default to SHAKE256
end
else if(start_i) begin
  mode_reg <= mode_i;         // 使用输入的mode_i
end


always @(posedge clk_i)
if(!rst_ni)
  data_buf <= 'h0;
else if(!sha3_hold) begin  // 只有在hold信号为低时才允许更新
  if(keccak_squeeze) begin
    // Extract rate portion from state for output
    case(mode_reg)
      MODE_SHAKE128: data_buf <= keccak_state_out[1599:256];  // 1344 bits
      MODE_SHAKE256: begin
        data_buf[1343:256] <= keccak_state_out[1599:512];  // 1088 bits
        data_buf[255:0] <= 'h0;
      end
      MODE_SHA3_256: begin  
        data_buf[1343:256] <= keccak_state_out[1599:512];  // 1088 bits
        data_buf[255:0] <= 'h0;
      end
      MODE_SHA3_512: begin
        data_buf[1343:768] <= keccak_state_out[1599:1024];  // 576 bits
        data_buf[767:0] <= 'h0;
      end
      MODE_SHA3_224: begin  
        data_buf[1343:192] <= keccak_state_out[1599:448];  // 1088 bits
        data_buf[255:0] <= 'h0;
      end
      MODE_SHA3_384: begin
        data_buf[1343:512] <= keccak_state_out[1599:768];  // 576 bits
        data_buf[767:0] <= 'h0;
      end
    endcase
  end
  else if(buf_en)
    data_buf <= {data_buf[1343-64:0], sampled_din};
end
  
assign buf_en = din_ready_o & din_valid_i & (last_din_i? last_din_byte_i!=0 : 1'b1) | 
                state==S_APPEND | 
                (dout_valid_o & dout_ready_i & state==S_SQUEEZE);

assign sampled_din = (din_ready_o & din_valid_i & last_din_i)? last_sampled_din :
                     state==S_APPEND? ((first_append & last_din_byte[2:0]==3'b000)? 
                                      {delimiter, 56'd0} : 64'd0) :
                     state==S_SQUEEZE? 64'd0 : din_i;

always @(*)
begin
  case(last_din_byte_i)
    1: last_sampled_din = {din_i[63-:1*8], delimiter, {6*8{1'b0}}};
    2: last_sampled_din = {din_i[63-:2*8], delimiter, {5*8{1'b0}}};
    3: last_sampled_din = {din_i[63-:3*8], delimiter, {4*8{1'b0}}};
    4: last_sampled_din = {din_i[63-:4*8], delimiter, {3*8{1'b0}}};
    5: last_sampled_din = {din_i[63-:5*8], delimiter, {2*8{1'b0}}};
    6: last_sampled_din = {din_i[63-:6*8], delimiter, {1*8{1'b0}}};
    7: last_sampled_din = {din_i[63-:7*8], delimiter};
    default: last_sampled_din = din_i;
  endcase
end


always @(posedge clk_i)
if(!rst_ni)
  byte_cnt <= 0;
else if(start_i | buf_overflow)
  byte_cnt <= 0;
else if(buf_en & !sha3_hold)  // 只有在hold信号为低时才允许更新
  byte_cnt <= byte_cnt_next;
  
assign byte_cnt_next = (state!=S_SQUEEZE & din_valid_i & last_din_i & 
                       last_din_byte_i==0)? byte_cnt : byte_cnt + 8;
assign buf_overflow  = buf_en & byte_cnt_next==rate_bytes;


always @(posedge clk_i)
if(!rst_ni)
  dout_buf_available <= 0;
else if(start_i)
  dout_buf_available <= 0;
else if(!sha3_hold) begin  // 只有在hold信号为低时才允许更新
  if(keccak_squeeze)
    dout_buf_available <= 1;
  else if(last_dout_buf & dout_ready_i)
    dout_buf_available <= 0;
end

// 用于�?测dout_valid_o上升沿的寄存�? - 修复sha3_hold控制逻辑
reg dout_valid_o_reg;
always @(posedge clk_i)
if(!rst_ni)
  dout_valid_o_reg <= 0;
else
  dout_valid_o_reg <= dout_valid_o;  // 始终跟踪dout_valid_o，不受sha3_hold影响

assign last_dout_buf = buf_overflow;


always @(posedge clk_i)
if(!rst_ni)
  state <= S_IDLE;
else if(start_i)
  state <= S_ABSORB;
else if(!sha3_hold)  // 只有在hold信号为低时才允许状�?�转�?
  state <= nstate;
  
always @(*)
begin
  nstate = state;
  if(!sha3_hold) begin  // 只有在hold信号为低时才进行状�?�转换�?�辑
    case(state)
      S_IDLE      : if(start_i)
                      nstate = S_ABSORB;
      S_ABSORB    : if(din_valid_i & last_din_i & last_din_byte_i!=8 & 
                       byte_cnt==(rate_bytes-8))
                      nstate = S_LAST_FULL;
                    else if(buf_overflow)
                      nstate = S_FULL;
                    else if(din_valid_i & last_din_i)
                      nstate = S_APPEND;
      S_FULL      : if(keccak_ready)
                      nstate = (last_data | last_din_i & din_valid_i)? S_APPEND : S_ABSORB;
      S_APPEND    : if(buf_overflow)
                      nstate = S_LAST_FULL;
      S_LAST_FULL : if(keccak_ready)
                      nstate = S_SQUEEZE;
      S_SQUEEZE   : if(start_i)
                      nstate = S_ABSORB;
      default     : nstate = S_IDLE;
    endcase
  end
end

//last data signal - 添加sha3_hold控制
always @(posedge clk_i)
if(!rst_ni) begin
  last_data     <= 0;
  first_append  <= 0;
  last_din_byte <= 0;
end
else if(start_i) begin
  last_data     <= 0;
  first_append  <= 0;
  last_din_byte <= 0;
end
else if(!sha3_hold) begin  
  if(last_din_i & din_ready_o) begin
    last_data     <= 1;
    first_append  <= 1;
    last_din_byte <= last_din_byte_i;
  end
  else if (first_append & state==S_APPEND)
    first_append <= 0;
end

//data input ready
assign din_ready_o = state==S_ABSORB | state==S_FULL & keccak_ready & ~last_data;


assign keccak_start = (state==S_FULL | state==S_LAST_FULL) & keccak_ready & !sha3_hold;
assign keccak_squeeze = state==S_SQUEEZE & keccak_ready & 
                       (~dout_buf_available | last_dout_buf & dout_ready_i) & !sha3_hold;

// Create keccak_state_in based on mode
wire [1599:0] keccak_state_in_shake128;
wire [1599:0] keccak_state_in_shake256;
wire [1599:0] keccak_state_in_sha3_256;
wire [1599:0] keccak_state_in_sha3_512;
wire [1599:0] keccak_state_in_sha3_224;
wire [1599:0] keccak_state_in_sha3_384;

// SHAKE128: rate=1344, capacity=256
assign keccak_state_in_shake128 = {keccak_state_out[1599:256] ^ 
                                   {data_buf[1343:8],
                                    data_buf[7]^(state==S_LAST_FULL),
                                    data_buf[6:0]},
                                   keccak_state_out[255:0]};

// SHAKE256 and SHA3-256: rate=1088, capacity=512
assign keccak_state_in_shake256 = {keccak_state_out[1599-:1088] ^ 
                                   {data_buf[1087:8],
                                    data_buf[7]^(state==S_LAST_FULL),
                                    data_buf[6:0]},
                                   keccak_state_out[511:0]};

assign keccak_state_in_sha3_256 = keccak_state_in_shake256;  // Same rate/capacity

// SHA3-512: rate=576, capacity=1024
assign keccak_state_in_sha3_512 = {keccak_state_out[1599-:576] ^ 
                                   {data_buf[575:8],
                                    data_buf[7]^(state==S_LAST_FULL),
                                    data_buf[6:0]},
                                   keccak_state_out[1023:0]};

assign keccak_state_in_sha3_224 = {keccak_state_out[1599-:1152] ^ 
                                   {data_buf[1151:8],
                                    data_buf[7]^(state==S_LAST_FULL),
                                    data_buf[6:0]},
                                   keccak_state_out[447:0]};

assign keccak_state_in_sha3_384 = {keccak_state_out[1599-:832] ^ 
                                   {data_buf[831:8],
                                    data_buf[7]^(state==S_LAST_FULL),
                                    data_buf[6:0]},
                                   keccak_state_out[767:0]};
// Select appropriate state input
always @(*) begin
  case(mode_reg)
    MODE_SHAKE128: keccak_state_in = keccak_state_in_shake128;
    MODE_SHAKE256: keccak_state_in = keccak_state_in_shake256;
    MODE_SHA3_256: keccak_state_in = keccak_state_in_sha3_256;
    MODE_SHA3_512: keccak_state_in = keccak_state_in_sha3_512;
    MODE_SHA3_224: keccak_state_in = keccak_state_in_sha3_224;
    MODE_SHA3_384: keccak_state_in = keccak_state_in_sha3_384;
    default:       keccak_state_in = keccak_state_in_shake256;
  endcase
end

////////////////////////////////////////////////////////////////////////////////
// 原有输出（保持不变）
assign dout_o = data_buf[1343:1280];
assign dout_valid_o = dout_buf_available;

////////////////////////////////////////////////////////////////////////////////
// 新增完整R位输�? - 修复hold期间的输出�?�辑
// �?测dout_valid_o的上升沿，产生一个时钟周期的脉冲
wire dout_valid_rising_edge;
assign dout_valid_rising_edge = dout_valid_o & ~dout_valid_o_reg;

// 完整R位输�? - 只有�?!sha3_hold时才允许输出脉冲
assign dout_full_o = (dout_valid_rising_edge & !sha3_hold) ? data_buf : 1344'h0;
assign dout_full_valid_o = dout_valid_rising_edge & !sha3_hold;

keccak_top keccak_top (
    .Clock    (clk_i            ),
    .Reset    (~rst_ni | start_i),
    .Start    (keccak_start     ),
    .Din      (keccak_state_in  ),
    .Req_more (keccak_squeeze   ),
    .Hold     (sha3_hold),
    .Ready    (keccak_ready     ),
    .Dout     (keccak_state_out ));
    
ila_0 u_ila_0 (
	.clk(clk_i), // input wire clk


	.probe0(rst_ni), // input wire [0:0]  probe0  
	.probe1(mode_i), // input wire [2:0]  probe1 
	.probe2(start_i), // input wire [0:0]  probe2 
	.probe3(din_i), // input wire [63:0]  probe3 
	.probe4(din_valid_i), // input wire [0:0]  probe4 
	.probe5(last_din_i), // input wire [0:0]  probe5 
	.probe6(last_din_byte_i), // input wire [3:0]  probe6 
	.probe7(dout_ready_i), // input wire [0:0]  probe7 
	.probe8(sha3_hold), // input wire [0:0]  probe8 
	.probe9(dout_full_o), // input wire [1343:0]  probe9 
	.probe10(dout_full_valid_o) // input wire [0:0]  probe10
);


endmodule