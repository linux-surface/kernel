// SPDX-License-Identifier: GPL-2.0-only
/*
 * Surface MMIO RAPL driver: package power limits through the MCHBAR.
 *
 * The Intel processors of the devices listed below have two copies of the package
 * power limits PL1 and PL2: one in an MSR and one in MMIO (MCHBAR). The processor
 * evaluates them separately ([ICL], [TGL]), so the lower enabled limit is in force
 * (measured on all listed devices).
 *
 * The kernel provides the MMIO copy through the processor thermal PCI device
 * (00:04.0), which the firmware of these devices does not expose. On the Surface
 * Pro 8 and Surface Pro 10 for Business, the firmware enables the MMIO copy at
 * boot with a PL1 below that of the MSR copy, which holds the processor below what
 * the MSR copy allows.
 *
 * Register the MMIO copy as powercap zone "intel-rapl-mmio" on these devices.
 *
 * Sources of the register details, referred to by the names in brackets:
 *
 * [ICL] Intel 341078-004, 10th Generation Core, U/Y platforms (Ice Lake),
 *       Datasheet Volume 2
 * [TGL] Intel 631122-003, 11th Generation Core, UP3/UP4/H35 platforms
 *       (Tiger Lake), Datasheet Volume 2a
 * [ADL] Intel 767625 and 767626, revision 1.3, 12th Generation Core
 *       (Alder Lake), Datasheet Volume 2. Both give the same values for all
 *       registers used here.
 * [MTL] Intel 795258-002, Core Ultra, H-series and U-series platforms
 *       (Meteor Lake), CFG and MEM Registers
 * [int340x] drivers/thermal/intel/int340x_thermal/processor_thermal_rapl.c
 *
 * Other processor generations are not covered. Check their datasheet before
 * adding a device.
 *
 * Copyright (C) 2026 Lars Schellhas van Kisfeld <lars.schellhas-van-kisfeld@schellhasconsulting.de>
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/bitfield.h>
#include <linux/bits.h>
#include <linux/cleanup.h>
#include <linux/dmi.h>
#include <linux/err.h>
#include <linux/intel_rapl.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/powercap.h>

/*
 * MCHBAR register, 64 bit, in the config space of the host bridge (00:00.0).
 * Offset and enable bit are the same in [ICL], [TGL], [ADL] and [MTL]. The address
 * bits differ, see struct srm_mchbar.
 */
#define SRM_PCI_MCHBAR_LO	0x48
#define SRM_PCI_MCHBAR_HI	0x4c
#define SRM_MCHBAR_ENABLE	BIT_ULL(0)

/* Not a hardware value: the page of the MCHBAR that holds all registers below. */
#define SRM_PAGE_OFFSET		0x5000
#define SRM_PAGE_SIZE		0x1000

/*
 * Offsets in the MCHBAR, the same in [ICL], [TGL], [ADL], [MTL] and [int340x].
 * Exception: POWER_INFO is only in [int340x], not in the datasheets. It is only
 * read.
 */
#define SRM_REG_PERF_STATUS	0x58f0
#define SRM_REG_POWER_INFO	0x5930
#define SRM_REG_POWER_UNIT	0x5938
#define SRM_REG_ENERGY_STATUS	0x593c
#define SRM_REG_POWER_LIMIT	0x59a0

/*
 * Fields of the power limit register. [int340x] uses all of them, at the same
 * position on every generation. The datasheets document:
 *
 *                               [ICL]     [TGL]     [ADL]     [MTL]
 *   PL1 limit, enable, window   yes       yes       yes       yes
 *   PL1 clamp                   reserved  reserved  yes       yes
 *   PL1 lock                    reserved  reserved  reserved  reserved
 *   PL2 limit, enable           yes       yes       yes       yes
 *   PL2 clamp, window           reserved  reserved  reserved  reserved
 *   PL2 lock                    yes       yes       yes       yes
 *
 * According to the datasheets, the PL2 lock bit locks the whole register.
 */
#define SRM_PL1_LIMIT		GENMASK_ULL(14, 0)
#define SRM_PL1_ENABLE		BIT_ULL(15)
#define SRM_PL1_CLAMP		BIT_ULL(16)
#define SRM_PL1_WINDOW		GENMASK_ULL(23, 17)
#define SRM_PL1_LOCK		BIT_ULL(31)
#define SRM_PL2_LIMIT		GENMASK_ULL(46, 32)
#define SRM_PL2_ENABLE		BIT_ULL(47)
#define SRM_PL2_CLAMP		BIT_ULL(48)
#define SRM_PL2_WINDOW		GENMASK_ULL(55, 49)
#define SRM_PL2_LOCK		BIT_ULL(63)

#define SRM_LOCK		(SRM_PL1_LOCK | SRM_PL2_LOCK)

/*
 * Fields that may be written. The clamp bits are included although some of them
 * are reserved in the datasheets: Windows and [int340x] write them as well. The
 * PL2 time window is reserved in all four datasheets and not written by Windows,
 * so it is left to the firmware. The lock bits are never written.
 */
#define SRM_WRITABLE		(SRM_PL1_LIMIT | SRM_PL1_ENABLE | SRM_PL1_CLAMP | \
				 SRM_PL1_WINDOW | SRM_PL2_LIMIT | SRM_PL2_ENABLE | \
				 SRM_PL2_CLAMP)

/* Field of the power unit register, the same in [ICL], [TGL], [ADL] and [MTL]. */
#define SRM_POWER_UNIT		GENMASK(3, 0)

/*
 * Refuse limits below this. This is a choice of this driver, not a limit of the
 * processors: 3 W is the lowest PL1 and PL2 that the Windows configuration of the
 * listed devices allows (Surface Pro 10 for Business).
 */
#define SRM_MIN_LIMIT_WATT	3

/**
 * struct srm_mchbar - Expected MCHBAR of a processor generation.
 * @addr:      Address. It is set by the firmware, not by the processor, and is not
 *             in the datasheets: this is the value read on the listed devices.
 * @addr_mask: Address bits of the MCHBAR register according to the datasheet of
 *             the generation. The other bits, except for the enable bit, are
 *             reserved.
 */
struct srm_mchbar {
	u64 addr;
	u64 addr_mask;
};

/* Ice Lake, address bits from [ICL]. Read on the Surface Book 3 (15"). */
static const struct srm_mchbar srm_mchbar_icl = {
	.addr = 0xfed10000,
	.addr_mask = GENMASK_ULL(38, 16),
};

/* Tiger Lake, address bits from [TGL]. Read on the Surface Pro 8. */
static const struct srm_mchbar srm_mchbar_tgl = {
	.addr = 0xfedc0000,
	.addr_mask = GENMASK_ULL(38, 17),
};

/* Alder Lake, address bits from [ADL]. Read on the Surface Pro 9 for Business. */
static const struct srm_mchbar srm_mchbar_adl = {
	.addr = 0xfedc0000,
	.addr_mask = GENMASK_ULL(41, 17),
};

/* Meteor Lake, address bits from [MTL]. Read on the Surface Pro 10 for Business. */
static const struct srm_mchbar srm_mchbar_mtl = {
	.addr = 0xfedc0000,
	.addr_mask = GENMASK_ULL(41, 17),
};

/*
 * Only add devices on which reading, writing, and restoring the register has been
 * tested. Match for the SKU: variants of a product can differ in processor and
 * firmware.
 */
static const struct dmi_system_id srm_dmi_table[] = {
	{
		.ident = "Surface Book 3 (15\")",
		.matches = {
			DMI_EXACT_MATCH(DMI_SYS_VENDOR, "Microsoft Corporation"),
			DMI_EXACT_MATCH(DMI_PRODUCT_SKU, "Surface_Book_3_1899"),
		},
		.driver_data = (void *)&srm_mchbar_icl,
	},
	{
		.ident = "Surface Pro 8 (Wi-Fi)",
		.matches = {
			DMI_EXACT_MATCH(DMI_SYS_VENDOR, "Microsoft Corporation"),
			DMI_EXACT_MATCH(DMI_PRODUCT_SKU, "Surface_Pro_8_1983"),
		},
		.driver_data = (void *)&srm_mchbar_tgl,
	},
	{
		.ident = "Surface Pro 9 for Business",
		.matches = {
			DMI_EXACT_MATCH(DMI_SYS_VENDOR, "Microsoft Corporation"),
			DMI_EXACT_MATCH(DMI_PRODUCT_SKU, "Surface_Pro_9_for_Business_2038"),
		},
		.driver_data = (void *)&srm_mchbar_adl,
	},
	{
		.ident = "Surface Pro 10 for Business",
		.matches = {
			DMI_EXACT_MATCH(DMI_SYS_VENDOR, "Microsoft Corporation"),
			DMI_EXACT_MATCH(DMI_PRODUCT_SKU, "Surface_Pro_10_for_Business_2079"),
		},
		.driver_data = (void *)&srm_mchbar_mtl,
	},
	{ }
};

static void __iomem *srm_base;
static struct rapl_package *srm_package;
static u64 srm_limit_at_load;

/* Serializes the read-modify-write cycles on the power limit register. */
static DEFINE_MUTEX(srm_lock);
static bool srm_removing;

/*
 * Same primitives as in [int340x], without PL4 and the priority level. The fields
 * of POWER_INFO are only in [int340x], like the register itself.
 */
static struct rapl_primitive_info srm_rpi[NR_RAPL_PRIMITIVES] = {
	[POWER_LIMIT1]		= PRIMITIVE_INFO_INIT(POWER_LIMIT1, SRM_PL1_LIMIT, 0,
						      RAPL_DOMAIN_REG_LIMIT, POWER_UNIT, 0),
	[POWER_LIMIT2]		= PRIMITIVE_INFO_INIT(POWER_LIMIT2, SRM_PL2_LIMIT, 32,
						      RAPL_DOMAIN_REG_LIMIT, POWER_UNIT, 0),
	[ENERGY_COUNTER]	= PRIMITIVE_INFO_INIT(ENERGY_COUNTER, GENMASK(31, 0), 0,
						      RAPL_DOMAIN_REG_STATUS, ENERGY_UNIT, 0),
	[FW_LOCK]		= PRIMITIVE_INFO_INIT(FW_LOCK, SRM_PL1_LOCK, 31,
						      RAPL_DOMAIN_REG_LIMIT, ARBITRARY_UNIT, 0),
	[FW_HIGH_LOCK]		= PRIMITIVE_INFO_INIT(FW_HIGH_LOCK, SRM_PL2_LOCK, 63,
						      RAPL_DOMAIN_REG_LIMIT, ARBITRARY_UNIT, 0),
	[PL1_ENABLE]		= PRIMITIVE_INFO_INIT(PL1_ENABLE, SRM_PL1_ENABLE, 15,
						      RAPL_DOMAIN_REG_LIMIT, ARBITRARY_UNIT, 0),
	[PL1_CLAMP]		= PRIMITIVE_INFO_INIT(PL1_CLAMP, SRM_PL1_CLAMP, 16,
						      RAPL_DOMAIN_REG_LIMIT, ARBITRARY_UNIT, 0),
	[PL2_ENABLE]		= PRIMITIVE_INFO_INIT(PL2_ENABLE, SRM_PL2_ENABLE, 47,
						      RAPL_DOMAIN_REG_LIMIT, ARBITRARY_UNIT, 0),
	[PL2_CLAMP]		= PRIMITIVE_INFO_INIT(PL2_CLAMP, SRM_PL2_CLAMP, 48,
						      RAPL_DOMAIN_REG_LIMIT, ARBITRARY_UNIT, 0),
	[TIME_WINDOW1]		= PRIMITIVE_INFO_INIT(TIME_WINDOW1, SRM_PL1_WINDOW, 17,
						      RAPL_DOMAIN_REG_LIMIT, TIME_UNIT, 0),
	[TIME_WINDOW2]		= PRIMITIVE_INFO_INIT(TIME_WINDOW2, SRM_PL2_WINDOW, 49,
						      RAPL_DOMAIN_REG_LIMIT, TIME_UNIT, 0),
	[THERMAL_SPEC_POWER]	= PRIMITIVE_INFO_INIT(THERMAL_SPEC_POWER, GENMASK(14, 0), 0,
						      RAPL_DOMAIN_REG_INFO, POWER_UNIT, 0),
	[MAX_POWER]		= PRIMITIVE_INFO_INIT(MAX_POWER, GENMASK_ULL(46, 32), 32,
						      RAPL_DOMAIN_REG_INFO, POWER_UNIT, 0),
	[MIN_POWER]		= PRIMITIVE_INFO_INIT(MIN_POWER, GENMASK_ULL(30, 16), 16,
						      RAPL_DOMAIN_REG_INFO, POWER_UNIT, 0),
	[MAX_TIME_WINDOW]	= PRIMITIVE_INFO_INIT(MAX_TIME_WINDOW, GENMASK_ULL(53, 48), 48,
						      RAPL_DOMAIN_REG_INFO, TIME_UNIT, 0),
	[THROTTLED_TIME]	= PRIMITIVE_INFO_INIT(THROTTLED_TIME, GENMASK(31, 0), 0,
						      RAPL_DOMAIN_REG_PERF, TIME_UNIT, 0),
};

static const struct rapl_defaults srm_defaults = {
	.check_unit = rapl_default_check_unit,
	.set_floor_freq = rapl_default_set_floor_freq,
	.compute_time_window = rapl_default_compute_time_window,
};

static void __iomem *srm_reg(u32 reg)
{
	return srm_base + (reg - SRM_PAGE_OFFSET);
}

/*
 * Exponent n of the power unit (1 W / 2^n), or 0 if the register is not valid. The
 * default in [ICL], [TGL], [ADL] and [MTL] is 3 (1/8 W).
 */
static u32 srm_power_unit(void)
{
	u32 unit = readl(srm_reg(SRM_REG_POWER_UNIT));

	if (unit == U32_MAX)
		return 0;

	return FIELD_GET(SRM_POWER_UNIT, unit);
}

static int srm_read_raw(int id, struct reg_action *ra, bool pmu_ctx)
{
	if (!ra->reg.mmio)
		return -EINVAL;

	ra->value = readq(ra->reg.mmio) & ra->mask;
	return 0;
}

static int srm_write_raw(int id, struct reg_action *ra)
{
	u64 val, min;
	u32 unit;

	/*
	 * rapl_remove_package() clears the enable and clamp bits of all limits.
	 * Keep that away from the register: it would switch off the limits that
	 * the firmware has set. srm_exit() restores the register instead.
	 */
	if (srm_removing)
		return -EPERM;

	if (ra->reg.mmio != srm_reg(SRM_REG_POWER_LIMIT) ||
	    (ra->mask & ~SRM_WRITABLE) || (ra->value & ~ra->mask))
		return -EPERM;

	guard(mutex)(&srm_lock);

	val = readq(ra->reg.mmio);
	if (val & SRM_LOCK)
		return -EPERM;

	val &= ~ra->mask;
	val |= ra->value;

	unit = srm_power_unit();
	if (!unit)
		return -EIO;

	/* Check the limit when it is set and when it is switched on. */
	min = (u64)SRM_MIN_LIMIT_WATT << unit;
	if ((ra->mask & SRM_PL1_LIMIT || ra->value & SRM_PL1_ENABLE) &&
	    FIELD_GET(SRM_PL1_LIMIT, val) < min)
		return -EINVAL;
	if ((ra->mask & SRM_PL2_LIMIT || ra->value & SRM_PL2_ENABLE) &&
	    FIELD_GET(SRM_PL2_LIMIT, val) < min)
		return -EINVAL;

	writeq(val, ra->reg.mmio);
	return 0;
}

static struct rapl_if_priv srm_priv = {
	.type = RAPL_IF_MMIO,
	/*
	 * PL1 and PL2 only. For Ice Lake, Tiger Lake, Alder Lake and Meteor Lake,
	 * PL4 is available through the MSR interface (intel_rapl_msr).
	 */
	.limits[RAPL_DOMAIN_PACKAGE] = BIT(POWER_LIMIT2),
	.read_raw = srm_read_raw,
	.write_raw = srm_write_raw,
	.defaults = &srm_defaults,
	.rpi = srm_rpi,
};

static int srm_check_mchbar(const struct srm_mchbar *expected)
{
	struct pci_dev *bridge;
	u32 lo, hi;
	u64 mchbar;
	int ret;

	bridge = pci_get_domain_bus_and_slot(0, 0, PCI_DEVFN(0, 0));
	if (!bridge)
		return -ENODEV;

	ret = pci_read_config_dword(bridge, SRM_PCI_MCHBAR_LO, &lo);
	if (!ret)
		ret = pci_read_config_dword(bridge, SRM_PCI_MCHBAR_HI, &hi);
	pci_dev_put(bridge);
	if (ret)
		return pcibios_err_to_errno(ret);

	mchbar = (u64)hi << 32 | lo;
	if (!(mchbar & SRM_MCHBAR_ENABLE) ||
	    (mchbar & expected->addr_mask) != expected->addr) {
		pr_err("unexpected MCHBAR %#llx, expected %#llx\n", mchbar, expected->addr);
		return -ENODEV;
	}

	return 0;
}

static int __init srm_init(void)
{
	union rapl_reg *regs = srm_priv.regs[RAPL_DOMAIN_PACKAGE];
	const struct srm_mchbar *mchbar;
	const struct dmi_system_id *match;
	struct pci_dev *pdev;
	int ret;

	match = dmi_first_match(srm_dmi_table);
	if (!match)
		return -ENODEV;

	/* If the processor thermal device exists, its driver provides the zone. */
	pdev = pci_get_domain_bus_and_slot(0, 0, PCI_DEVFN(4, 0));
	if (pdev) {
		pci_dev_put(pdev);
		return -ENODEV;
	}

	mchbar = match->driver_data;
	ret = srm_check_mchbar(mchbar);
	if (ret)
		return ret;

	srm_base = ioremap(mchbar->addr + SRM_PAGE_OFFSET, SRM_PAGE_SIZE);
	if (!srm_base)
		return -ENOMEM;

	/* With a wrong unit, the RAPL core would convert all limits wrongly. */
	if (!srm_power_unit()) {
		pr_err("invalid power unit\n");
		ret = -ENODEV;
		goto err_unmap;
	}

	srm_limit_at_load = readq(srm_reg(SRM_REG_POWER_LIMIT));

	srm_priv.reg_unit.mmio = srm_reg(SRM_REG_POWER_UNIT);
	regs[RAPL_DOMAIN_REG_LIMIT].mmio = srm_reg(SRM_REG_POWER_LIMIT);
	regs[RAPL_DOMAIN_REG_STATUS].mmio = srm_reg(SRM_REG_ENERGY_STATUS);
	regs[RAPL_DOMAIN_REG_PERF].mmio = srm_reg(SRM_REG_PERF_STATUS);
	regs[RAPL_DOMAIN_REG_INFO].mmio = srm_reg(SRM_REG_POWER_INFO);

	srm_priv.control_type = powercap_register_control_type(NULL, "intel-rapl-mmio", NULL);
	if (IS_ERR(srm_priv.control_type)) {
		ret = PTR_ERR(srm_priv.control_type);
		goto err_unmap;
	}

	srm_package = rapl_add_package(0, &srm_priv, false);
	if (IS_ERR(srm_package)) {
		ret = PTR_ERR(srm_package);
		goto err_unregister;
	}

	return 0;

err_unregister:
	powercap_unregister_control_type(srm_priv.control_type);
err_unmap:
	iounmap(srm_base);
	return ret;
}
module_init(srm_init);

static void __exit srm_exit(void)
{
	u64 val;

	srm_removing = true;
	rapl_remove_package(srm_package);
	powercap_unregister_control_type(srm_priv.control_type);

	/* Restore the limits found at load. */
	val = readq(srm_reg(SRM_REG_POWER_LIMIT));
	if (val != srm_limit_at_load && !(val & SRM_LOCK))
		writeq(srm_limit_at_load, srm_reg(SRM_REG_POWER_LIMIT));

	iounmap(srm_base);
}
module_exit(srm_exit);

MODULE_AUTHOR("Lars Schellhas van Kisfeld <lars.schellhas-van-kisfeld@schellhasconsulting.de>");
MODULE_DESCRIPTION("Surface MMIO RAPL Driver");
MODULE_LICENSE("GPL");
MODULE_IMPORT_NS("INTEL_RAPL");
MODULE_ALIAS("dmi:*:svnMicrosoftCorporation:pnSurface*:*");
