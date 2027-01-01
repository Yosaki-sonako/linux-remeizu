// SPDX-License-Identifier: GPL-2.0-only
/* MT6351 storage LDOs, using register/voltage data from MediaTek's BSP. */
/* Copyright (C) 2015 MediaTek Inc. */

#include <linux/module.h>
#include <linux/mfd/mt6351/registers.h>
#include <linux/mfd/mt6397/core.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>
#include <linux/regulator/driver.h>

static const unsigned int mt6351_vemc_voltages[] = { 3000000, 3300000 };
static const unsigned int mt6351_vmch_voltages[] = { 3000000, 3300000 };
static const unsigned int mt6351_vmc_voltages[] = {
	1200000, 1300000, 1500000, 1800000,
	2000000, 2900000, 3000000, 3300000,
};
static const unsigned int mt6351_vibr_voltages[] = {
	1200000, 1300000, 1500000, 1800000,
	2000000, 2800000, 3000000, 3300000,
};

static const struct regulator_ops mt6351_ldo_ops = {
	.list_voltage = regulator_list_voltage_table,
	.map_voltage = regulator_map_voltage_iterate,
	.set_voltage_sel = regulator_set_voltage_sel_regmap,
	.get_voltage_sel = regulator_get_voltage_sel_regmap,
	.enable = regulator_enable_regmap,
	.disable = regulator_disable_regmap,
	.is_enabled = regulator_is_enabled_regmap,
};

/* LDOs with a fixed output: only the enable bit is programmable. */
static const struct regulator_ops mt6351_fixed_ops = {
	.enable = regulator_enable_regmap,
	.disable = regulator_disable_regmap,
	.is_enabled = regulator_is_enabled_regmap,
};

/* Always-on linear buck (VSRAM_PROC): voltage-only, never disabled. */
static const struct regulator_ops mt6351_buck_linear_ops = {
	.list_voltage = regulator_list_voltage_linear,
	.map_voltage = regulator_map_voltage_linear,
	.set_voltage_sel = regulator_set_voltage_sel_regmap,
	.get_voltage_sel = regulator_get_voltage_sel_regmap,
	.set_voltage_time_sel = regulator_set_voltage_time_sel,
};

#define MT6351_LDO(_id, _name, _en, _vsel, _mask) { \
	.name = #_name, \
	.of_match = "ldo-" #_name, \
	.regulators_node = "regulators", \
	.id = _id, \
	.ops = &mt6351_ldo_ops, \
	.type = REGULATOR_VOLTAGE, \
	.owner = THIS_MODULE, \
	.n_voltages = ARRAY_SIZE(mt6351_##_name##_voltages), \
	.volt_table = mt6351_##_name##_voltages, \
	.enable_reg = _en, \
	.enable_mask = BIT(1), \
	.vsel_reg = _vsel, \
	.vsel_mask = _mask, \
}

#define MT6351_FIXED(_id, _name, _en, _uv) { \
	.name = #_name, \
	.of_match = "ldo-" #_name, \
	.regulators_node = "regulators", \
	.id = _id, \
	.ops = &mt6351_fixed_ops, \
	.type = REGULATOR_VOLTAGE, \
	.owner = THIS_MODULE, \
	.n_voltages = 1, \
	.fixed_uV = _uv, \
	.enable_reg = _en, \
	.enable_mask = BIT(1), \
}

static const struct regulator_desc mt6351_regulators[] = {
	MT6351_LDO(0, vemc, MT6351_LDO_VEMC_CON0,
		   MT6351_VEMC_ANA_CON0, BIT(8)),
	MT6351_LDO(1, vmch, MT6351_LDO_VMCH_CON0,
		   MT6351_VMCH_ANA_CON0, BIT(8)),
	MT6351_LDO(2, vmc, MT6351_LDO_VMC_CON0,
		   MT6351_VMC_ANA_CON0, GENMASK(10, 8)),
	MT6351_LDO(4, vibr, MT6351_LDO_VIBR_CON0,
		   MT6351_VIBR_ANA_CON0, GENMASK(10, 8)),
	/*
	 * Fixed rails the MT6755 boards hang consumers on (touch AVDD28 and
	 * VDDIO).  The BSP lists them as enable-only: PMIC_RG_VIO18_EN,
	 * PMIC_RG_VIO28_EN and PMIC_RG_VLDO28_EN_0, each bit 1.
	 */
	MT6351_FIXED(5, vio18, MT6351_LDO_VIO18_CON0, 1800000),
	MT6351_FIXED(6, vio28, MT6351_LDO_VIO28_CON0, 2800000),
	MT6351_FIXED(7, vldo28, MT6351_LDO_VLDO28_CON3, 2800000),
	/* CONNSYS connectivity rails (Wi-Fi/BT/GPS) */
	MT6351_FIXED(8, vcn28, MT6351_LDO_VCN28_CON0, 2800000),
	MT6351_FIXED(9, vcn18, MT6351_LDO_VCN18_CON0, 1800000),
	{
		.name = "vcn33_bt",
		.of_match = "ldo-vcn33-bt",
		.regulators_node = "regulators",
		.id = 10,
		.ops = &mt6351_fixed_ops,
		.type = REGULATOR_VOLTAGE,
		.owner = THIS_MODULE,
		.n_voltages = 1,
		.fixed_uV = 3300000,
		.enable_reg = MT6351_LDO_VCN33_CON3,
		.enable_mask = BIT(1),
	},
	{
		.name = "vcn33_wifi",
		.of_match = "ldo-vcn33-wifi",
		.regulators_node = "regulators",
		.id = 11,
		.ops = &mt6351_fixed_ops,
		.type = REGULATOR_VOLTAGE,
		.owner = THIS_MODULE,
		.n_voltages = 1,
		.fixed_uV = 3300000,
		.enable_reg = MT6351_LDO_VCN33_CON4,
		.enable_mask = BIT(1),
	},
	/*
	 * VUSB33 feeds the USB transceiver. The BSP register map exposes only
	 * RG_VUSB33_EN (bit 1 of CON0) and no voltage selector, i.e. the rail
	 * is a fixed 3.3 V; model it as such rather than as a variable LDO.
	 */
	{
		.name = "vusb33",
		.of_match = "ldo-vusb33",
		.regulators_node = "regulators",
		.id = 3,
		.ops = &mt6351_fixed_ops,
		.type = REGULATOR_VOLTAGE,
		.owner = THIS_MODULE,
		.n_voltages = 1,
		.fixed_uV = 3300000,
		.enable_reg = MT6351_LDO_VUSB33_CON0,
		.enable_mask = BIT(1),
	},
};

static int mt6351_regulator_probe(struct platform_device *pdev)
{
	struct mt6397_chip *chip = dev_get_drvdata(pdev->dev.parent);
	struct regulator_config config = { };
	struct regulator_dev *rdev;
	unsigned int revision, vsram_con0 = 0;
	struct regulator_desc vsram_desc, *desc;
	int i, ret;

	if (!chip || !chip->regmap)
		return -ENODEV;

	ret = regmap_read(chip->regmap, MT6351_SWCID, &revision);
	if (ret)
		return ret;

	/* E1 has different VMC tables; only the proven E2/E3 map is exposed. */
	if (revision != 0x5120 && revision != 0x5130)
		return dev_err_probe(&pdev->dev, -ENODEV,
				     "unsupported PMIC revision %#x\n", revision);

	device_set_of_node_from_dev(&pdev->dev, pdev->dev.parent);
	config.dev = &pdev->dev;
	config.regmap = chip->regmap;

	for (i = 0; i < ARRAY_SIZE(mt6351_regulators); i++) {
		rdev = devm_regulator_register(&pdev->dev,
					      &mt6351_regulators[i], &config);
		if (IS_ERR(rdev))
			return dev_err_probe(&pdev->dev, PTR_ERR(rdev),
					     "failed to register %s\n",
					     mt6351_regulators[i].name);
	}

	/*
	 * Register VSRAM_PROC buck for CPU DVFS voltage tracking.
	 * Use VOSEL_ON (0x06aa) if HW VOSEL_CTRL (CON0 bit 1) is active,
	 * otherwise SW VOSEL (0x06a8) as left by LK.
	 */
	regmap_read(chip->regmap, MT6351_BUCK_VSRAM_PROC_CON0, &vsram_con0);
	vsram_desc = (struct regulator_desc) {
		.name = "vsram-proc",
		.of_match = "buck-vsram-proc",
		.regulators_node = "regulators",
		.id = 12,
		.ops = &mt6351_buck_linear_ops,
		.type = REGULATOR_VOLTAGE,
		.owner = THIS_MODULE,
		.n_voltages = 128,
		.min_uV = 600000,
		.uV_step = 6250,
		.ramp_delay = 6250,
		.vsel_reg = (vsram_con0 & BIT(1)) ?
			    MT6351_BUCK_VSRAM_PROC_VOSEL_ON :
			    MT6351_BUCK_VSRAM_PROC_VOSEL,
		.vsel_mask = 0x7f,
	};
	desc = devm_kmemdup(&pdev->dev, &vsram_desc, sizeof(vsram_desc), GFP_KERNEL);
	if (!desc)
		return -ENOMEM;
	rdev = devm_regulator_register(&pdev->dev, desc, &config);
	if (IS_ERR(rdev))
		return dev_err_probe(&pdev->dev, PTR_ERR(rdev),
				     "failed to register vsram-proc\n");

	return 0;
}

static const struct platform_device_id mt6351_regulator_ids[] = {
	{ "mt6351-regulator" },
	{ }
};
MODULE_DEVICE_TABLE(platform, mt6351_regulator_ids);

static struct platform_driver mt6351_regulator_driver = {
	.driver = { .name = "mt6351-regulator" },
	.probe = mt6351_regulator_probe,
	.id_table = mt6351_regulator_ids,
};
module_platform_driver(mt6351_regulator_driver);

MODULE_DESCRIPTION("MediaTek MT6351 storage regulator driver");
MODULE_LICENSE("GPL");
