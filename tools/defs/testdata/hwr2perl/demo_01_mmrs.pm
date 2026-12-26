# Hand-made table in the hwr2perl layout, for the tests. Not from any real chip.

$demo_01_defined = 1;

%demo_01_00000_flds =
(
#  LABEL           IND  POS  LEN  FIELD_DATA_MASK     MODE  F  RESET_VALUE         DESCRIPTION
   "RSVD0"    => [   0,   8,  56, 0xFFFFFFFFFFFFFF00, 0x00, 0, 0x0000000000000000, "Reserved" ],
   "COUNT"    => [   1,   4,   4, 0x00000000000000F0, 0x00, 1, 0x0000000000000005, "Entries \"in use\" (0-15); see below)" ],
   "GO(1:0)"  => [   2,   2,   2, 0x000000000000000C, 0x02, 0, 0x0000000000000000, "Start" ],
   "RSVD1"    => [   3,   0,   2, 0x0000000000000003, 0x00, 0, 0x0000000000000000, "Reserved" ],
);

%demo_01_00000_def =
( NAME    => "DM_CONTROL",
  ADDRESS => 0x0000000000001000,
  NOTE    => "Control",
  RESET   => 0x0000000000000050,
  FIELDS  => \%demo_01_00000_flds
);

# No field states a reset value, and two of them overlap.
%demo_01_00001_flds =
(
   "LOW"      => [   0,   0,   4, 0x000000000000000F, 0x00, 0, 0x0000000000000000, "" ],
   "BIT"      => [   1,   0,   1, 0x0000000000000001, 0x00, 0, 0x0000000000000000, "" ],
   "HIGH"     => [   2,   8,   8, 0x000000000000FF00, 0x00, 0, 0x0000000000000000, "" ],
);

%demo_01_00001_def =
( NAME    => "DM_STATUS",
  ADDRESS => 0x0000000000001008,
  NOTE    => "Status",
  RESET   => 0x0000000000000000,
  FIELDS  => \%demo_01_00001_flds
);

# A pair of 16-bit registers in one word.
%demo_01_00002_flds =
(
   "VALUE"    => [   0,   0,  16, 0x000000000000FFFF, 0x00, 0, 0x0000000000000000, "" ],
);

%demo_01_00002_def =
( NAME    => "DM_PAIR_LOW",
  ADDRESS => 0x0000000000001010,
  NOTE    => "",
  RESET   => 0x0000000000000000,
  FIELDS  => \%demo_01_00002_flds
);

%demo_01_00003_def =
( NAME    => "DM_PAIR_HIGH",
  ADDRESS => 0x0000000000001012,
  NOTE    => "",
  RESET   => 0x0000000000000000,
  FIELDS  => \%demo_01_00002_flds
);

# A good field and a one-bit entry inside it whose position and mask disagree.
%demo_01_00004_flds =
(
   "DEVICE"   => [   0,   0,   3, 0x0000000000000007, 0x00, 0, 0x0000000000000000, "" ],
   "PCI"      => [   1,   8,   1, 0x0000000000000002, 0x00, 0, 0x0000000000000000, "" ],
);

%demo_01_00004_def =
( NAME    => "DM_FAULT",
  ADDRESS => 0x0000000000001018,
  NOTE    => "Fault",
  RESET   => 0x0000000000000000,
  FIELDS  => \%demo_01_00004_flds
);

%demo_01_mmr_by_name = (
   DM_CONTROL => \%demo_01_00000_def,
);

sub demo_01_mmr_search_name
{  return($demo_01_mmr_by_name{$_[0]}) if ( $#_ == 0 );
}
1;
