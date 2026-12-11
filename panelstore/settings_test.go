package panelstore

import "gorm.io/gorm"

type testSetting struct {
	ID    uint
	Key   string
	Value string
}

func (testSetting) TableName() string { return "settings" }

type testSettings struct{}

var testStore = New(testSettings{})

func (testSettings) Read(tx *gorm.DB, key string) (string, bool, error) {
	var row testSetting
	result := tx.Where("key = ?", key).Limit(1).Find(&row)
	return row.Value, result.RowsAffected != 0, result.Error
}

func (testSettings) Write(tx *gorm.DB, key, value string) error {
	result := tx.Model(&testSetting{}).Where("key = ?", key).Update("value", value)
	if result.Error != nil || result.RowsAffected != 0 {
		return result.Error
	}
	return tx.Create(&testSetting{Key: key, Value: value}).Error
}

func (testSettings) Delete(tx *gorm.DB, keys ...string) error {
	return tx.Where("key IN ?", keys).Delete(&testSetting{}).Error
}

func (testSettings) ReserveWrite(tx *gorm.DB) error {
	return tx.Exec("UPDATE settings SET value = value WHERE 0").Error
}
